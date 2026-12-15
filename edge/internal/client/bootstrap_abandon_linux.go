//go:build linux

package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"unsafe"
)

// Abandonment retires exactly one proven never-prepared adoption plan so a
// corrected bootstrap can stage the same unchanged source. It is not rollback,
// uninstall or source restoration: it never touches the source, a service,
// an account or destination state, and it never deletes plan evidence.
const (
	abandonMarker  = "abandoned.json"
	abandonArchive = "/var/lib/tam-edge/bootstrap/.abandoned"
	abandonCommand = "adoption-abandon-staged"
)

type abandonFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// The marker is deterministic so an interrupted command republishes the same
// bytes; it binds the plan, source evidence and the full staged inventory.
type adoptionAbandonment struct {
	Format       int           `json:"format"`
	Command      string        `json:"command"`
	Instance     string        `json:"instance"`
	PlanID       string        `json:"plan_id"`
	PlanSHA256   string        `json:"plan_sha256"`
	SourceSHA256 string        `json:"source_sha256"`
	Files        []abandonFile `json:"files"`
}

// Archive names contain a dot, so no bootstrap enumeration treats them as instances.
func abandonName(instance, id string) string { return instance + "." + id }

// abandonMarked refuses on any marker entry, including an unreadable one.
func abandonMarked(d *managedDir) bool { return entryPresent(d, abandonMarker) }

// entryPresent is true unless the name is provably absent; links and other
// unopenable entries count as present.
func entryPresent(d *managedDir, n string) bool {
	fd, e := syscall.Openat(int(d.f.Fd()), n, syscall.O_RDONLY|syscall.O_NOATIME|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e == nil {
		syscall.Close(fd)
	}
	return e != syscall.ENOENT
}

func renameNoReplace(from *managedDir, old string, to *managedDir, name string) error {
	if !safeName(old) || !safeName(name) {
		return errBootstrap
	}
	p0, e := syscall.BytePtrFromString(old)
	if e != nil {
		return errBootstrap
	}
	p1, e := syscall.BytePtrFromString(name)
	if e != nil {
		return errBootstrap
	}
	const renameNoReplaceFlag = 1
	if sysRenameat2 == 0 {
		return errBootstrap
	}
	_, _, errno := syscall.Syscall6(sysRenameat2, from.f.Fd(), uintptr(unsafe.Pointer(p0)), to.f.Fd(), uintptr(unsafe.Pointer(p1)), renameNoReplaceFlag, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// abandon is idempotent: a completed archive of this exact plan is re-proven
// and re-synced without opening the instance path, which may already hold a
// replacement plan. Any other state is verified from scratch under the lease.
func (c *adoptionAdmin) abandon(ctx context.Context, instance, id string) (string, error) {
	a := c.a
	if !freshInstance(instance) || !uuidV4.MatchString(id) {
		return "", errBootstrap
	}
	name := abandonName(instance, id)
	archived := abandonArchive + "/" + name
	done, e := c.archived(instance, id)
	if e != nil {
		return "", e
	}
	if done {
		return archived, a.global(func() error { return abandonSync(a) })
	}
	e = a.lease(instance, id, true, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		record, e := c.abandonable(ctx, d, p, r)
		if e != nil {
			return e
		}
		if e = a.point("abandon-verified"); e != nil {
			return e
		}
		// From this durable point every ordinary lease of this inode refuses.
		if e = freshPublish(d, abandonMarker, freshJSON(record), 0600); e != nil {
			return e
		}
		if e = a.point("abandon-marker"); e != nil {
			return e
		}
		// Stage publishes and reserves instance names under the same global lock.
		return a.global(func() error {
			base, e := a.fs.dir("/var/lib/tam-edge/bootstrap", false, a.fs.uid, 0700)
			if e != nil {
				return e
			}
			defer base.f.Close()
			if !a.current(d, instance) {
				return errBootstrap
			}
			archive, e := a.fs.dir(abandonArchive, true, a.fs.uid, 0700)
			if e != nil {
				return e
			}
			defer archive.f.Close()
			if e = renameNoReplace(base, instance, archive, name); e != nil {
				return e
			}
			if e = a.point("abandon-renamed"); e != nil {
				return e
			}
			if e = archive.f.Sync(); e != nil {
				return e
			}
			if e = a.point("abandon-archive-synced"); e != nil {
				return e
			}
			if e = base.f.Sync(); e != nil {
				return e
			}
			return a.point("abandon-complete")
		})
	})
	if e != nil {
		return "", e
	}
	return archived, nil
}

func abandonSync(a *freshAdmin) error {
	for _, p := range []string{abandonArchive, "/var/lib/tam-edge/bootstrap"} {
		d, e := a.fs.dir(p, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		e = d.f.Sync()
		d.f.Close()
		if e != nil {
			return e
		}
	}
	return nil
}

// abandonable proves the staged-only state. It runs under the instance lease and
// outside the global lock, because source inspection waits on systemd.
func (c *adoptionAdmin) abandonable(ctx context.Context, d *managedDir, p *freshPlan, r *freshRecord) (adoptionAbandonment, error) {
	a := c.a
	var out adoptionAbandonment
	if p.Source == "" || r.Phase != "staged" || r.UID != 0 || r.GID != 0 || p.Config.BootstrapID != r.ID || p.Config.Instance != r.Instance || p.Config.UID != 0 || p.Config.GID != 0 || p.Config.BootstrapPlan != "" {
		return out, errBootstrap
	}
	s, e := loadAdoptionSource(d, p)
	if e != nil {
		return out, e
	}
	root := &bootstrapRoot{d.f, a.fs.uid}
	t, e := (&bootstrapJournal{root: root}).load()
	if e != nil || t != (bootstrapTransaction{Format: 1, ID: r.ID, PlanSHA256: r.Plan, Phase: bootstrapStaged, Authority: bootstrapSource}) {
		return out, errBootstrap
	}
	if e = a.verifyStaged(d, p); e != nil {
		return out, errBootstrap
	}
	// Exact staged inventory. A fence marker, copy/retirement evidence, an
	// interrupted journal temp file or any other entry is progression evidence.
	canonical := map[string][]byte{"plan.json": freshJSON(*p), "fresh.json": freshJSON(*r), "source.json": freshJSON(*s), "transaction.json": freshJSON(t), "initial-runtime": nil}
	for _, f := range p.Descriptor.Files {
		if _, dup := canonical[f.Name]; dup {
			return out, errBootstrap
		}
		canonical[f.Name] = nil
	}
	names, e := root.names(len(canonical) + 1)
	if e != nil {
		return out, e
	}
	marked := false
	for _, n := range names {
		if n == abandonMarker {
			marked = true
			continue
		}
		want, ok := canonical[n]
		if !ok {
			return out, errBootstrap
		}
		v, e := root.read(n, 64<<20)
		if e != nil || (want != nil && !bytes.Equal(v.bytes, want)) {
			return out, errBootstrap
		}
		out.Files = append(out.Files, abandonFile{n, v.Size, v.SHA256})
	}
	if len(out.Files) != len(canonical) || marked != abandonMarked(d) {
		return out, errBootstrap
	}
	sort.Slice(out.Files, func(i, j int) bool { return out.Files[i].Name < out.Files[j].Name })
	if e = a.destinationAbsent(r.Instance); e != nil {
		return out, e
	}
	if e = a.host.Absent("tam-edge-" + r.Instance); e != nil {
		return out, errBootstrap
	}
	if e = a.unitConflicts(r.Instance); e != nil {
		return out, e
	}
	if stopped, e := a.host.Stopped(ctx, r.Instance); e != nil || !stopped {
		return out, errBootstrap
	}
	// No retirement or fence may exist for this plan on the source side.
	if x, e := a.fs.dir(adoptionRetired(s, r.ID), false, a.fs.uid, 0700); e == nil {
		x.f.Close()
		return out, errBootstrap
	} else if !os.IsNotExist(e) {
		return out, errBootstrap
	}
	if x, e := a.fs.dir("/etc/systemd/system/"+s.Unit+".d", false, a.fs.uid, 0755); e == nil {
		fenced := entryPresent(x, "90-tam-adoption.conf")
		x.f.Close()
		if fenced {
			return out, errBootstrap
		}
	} else if !os.IsNotExist(e) {
		return out, errBootstrap
	}
	// The live source must be byte-for-byte the staged evidence: same unit,
	// fragment, executable link/target, state inode, registration and key, and
	// the same enabled/active state. Inspection reads with O_NOATIME.
	live, e := c.inspect(ctx, s.Unit, s.State, s.Executable, p.Config.Audience)
	if e != nil || !bytes.Equal(freshJSON(live), freshJSON(*s)) {
		return out, errBootstrap
	}
	if ctx.Err() != nil {
		return out, errBootstrap
	}
	out.Format = 1
	out.Command = abandonCommand
	out.Instance = r.Instance
	out.PlanID = r.ID
	out.PlanSHA256 = r.Plan
	out.SourceSHA256 = p.Source
	return out, nil
}

// archived re-proves a completed archive of exactly this plan: marker binding
// and the full recorded inventory with no extra entry.
func (c *adoptionAdmin) archived(instance, id string) (bool, error) {
	a := c.a
	d, e := a.fs.dir(abandonArchive+"/"+abandonName(instance, id), false, a.fs.uid, 0700)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, errBootstrap
	}
	defer d.f.Close()
	if abandonRecordValid(&bootstrapRoot{d.f, a.fs.uid}, instance, id) != nil {
		return false, errBootstrap
	}
	return true, nil
}

func abandonRecord(root *bootstrapRoot, instance, id string) (adoptionAbandonment, error) {
	var m adoptionAbandonment
	v, e := root.read(abandonMarker, 64<<10)
	if e != nil || bootstrapClosedJSON(v.bytes, &m) != nil || !bytes.Equal(freshJSON(m), v.bytes) || m.Format != 1 || m.Command != abandonCommand || m.Instance != instance || m.PlanID != id || !bootstrapHash.MatchString(m.PlanSHA256) || !bootstrapHash.MatchString(m.SourceSHA256) || len(m.Files) == 0 || len(m.Files) > 32 {
		return m, errBootstrap
	}
	return m, nil
}

func abandonRecordValid(root *bootstrapRoot, instance, id string) error {
	m, e := abandonRecord(root, instance, id)
	if e != nil {
		return e
	}
	names, e := root.names(len(m.Files) + 1)
	if e != nil || len(names) != len(m.Files)+1 {
		return errBootstrap
	}
	want := map[string]abandonFile{}
	for _, f := range m.Files {
		if _, dup := want[f.Name]; dup || f.Name == abandonMarker {
			return errBootstrap
		}
		want[f.Name] = f
	}
	for _, n := range names {
		if n == abandonMarker {
			continue
		}
		f, ok := want[n]
		if !ok {
			return errBootstrap
		}
		v, e := root.read(n, 64<<20)
		if e != nil || v.Size != f.Size || v.SHA256 != f.SHA256 {
			return errBootstrap
		}
		if (n == "plan.json" && v.SHA256 != m.PlanSHA256) || (n == "source.json" && v.SHA256 != m.SourceSHA256) {
			return errBootstrap
		}
	}
	return nil
}

// abandonState reports read-only status for a plan that ordinary leases refuse.
func (c *adoptionAdmin) abandonState(instance, id string) string {
	if done, e := c.archived(instance, id); e == nil && done {
		return "abandoned"
	}
	d, e := c.a.fs.dir(filepath.Join(freshBase, instance), false, c.a.fs.uid, 0700)
	if e != nil {
		return ""
	}
	defer d.f.Close()
	if _, e = abandonRecord(&bootstrapRoot{d.f, c.a.fs.uid}, instance, id); e == nil {
		return "abandon_pending"
	}
	return ""
}
