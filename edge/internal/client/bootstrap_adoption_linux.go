//go:build linux

package client

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Immutable source evidence is part of the stage plan, never added to a fresh
// enrollment. Advisory inventory hashes are deliberately not final snapshots.
type adoptionSource struct {
	Unit         string `json:"unit"`
	State        string `json:"state"`
	Executable   string `json:"executable"`
	Fragment     string `json:"fragment"`
	FragmentHash string `json:"fragment_hash"`
	Link         string `json:"link"`
	LinkDevice   uint64 `json:"link_device"`
	LinkInode    uint64 `json:"link_inode"`
	TargetDevice uint64 `json:"target_device"`
	TargetInode  uint64 `json:"target_inode"`
	TargetHash   string `json:"target_hash"`
	TargetSize   int64  `json:"target_size"`
	StateDevice  uint64 `json:"state_device"`
	StateInode   uint64 `json:"state_inode"`
	Registration string `json:"registration"`
	Thumbprint   string `json:"thumbprint"`
	Enabled      string `json:"enabled"`
	Active       string `json:"active"`
}

var adoptionUnit = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,100}\.service$`)
var adoptionPath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

func adoptionSafePath(s string) bool {
	return adoptionPath.MatchString(s) && filepath.Clean(s) == s && s != "/"
}

// The registration is Center-issued (UUIDv7 in practice), so it follows the
// enrolled-state contract in validateState, not the client-generated v4 rule.
func loadAdoptionSource(d *managedDir, p *freshPlan) (*adoptionSource, error) {
	b, e := d.read("source.json", 16384)
	var s adoptionSource
	if e != nil || freshHash(b) != p.Source || bootstrapClosedJSON(b, &s) != nil || !adoptionUnit.MatchString(s.Unit) || !adoptionLocations(s.State, s.Executable) || s.Fragment != "/etc/systemd/system/"+s.Unit || !bootstrapHash.MatchString(s.FragmentHash) || !bootstrapHash.MatchString(s.TargetHash) || !uuidAny.MatchString(s.Registration) || s.StateInode == 0 || s.TargetInode == 0 {
		return nil, errBootstrap
	}
	return &s, nil
}

// The adapter must prove stopped/empty cgroup/no jobs/no competing executable
// before returning from Stop or Check. Tests inject it; the CLI uses systemd.
type adoptionHost interface {
	Inspect(context.Context, string, string, string) (*adoptionSource, error)
	Fence(context.Context, *adoptionSource, string, string) error
	Check(context.Context, *adoptionSource, string, string) error
}
type adoptionAdmin struct {
	a       *freshAdmin
	source  adoptionHost
	reserve func(*managedDir, int64) error
}

func (c *adoptionAdmin) inspect(ctx context.Context, unit, state, exe, audience string) (*adoptionSource, error) {
	if !adoptionLocations(state, exe) {
		return nil, errBootstrap
	}
	s, e := c.source.Inspect(ctx, unit, state, exe)
	if e != nil {
		return nil, e
	}
	d, e := c.a.fs.dir(state, false, c.a.fs.uid, 0700)
	if e != nil {
		return nil, e
	}
	defer d.f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(d.f.Fd()), &st) != nil {
		return nil, errBootstrap
	}
	v, e := inspectBootstrapImport(&bootstrapRoot{d.f, c.a.fs.uid}, audience)
	if e != nil {
		return nil, e
	}
	s.StateDevice = uint64(st.Dev)
	s.StateInode = st.Ino
	s.Registration = v.state.RegistrationID
	s.Thumbprint = v.state.KeyThumbprint
	return s, nil
}

func (c *adoptionAdmin) stage(ctx context.Context, in freshStageInput, unit, state, exe string) (string, error) {
	s, e := c.inspect(ctx, unit, state, exe, in.audience)
	if e != nil {
		return "", e
	}
	// Reservation and stage publication share the global lock in stageSource.
	return c.a.stageSource(in, s)
}

// Reserve source, registration and thumbprint across instances before publishing
// an adoption. Called only under the short global publication lock.
func (a *freshAdmin) reserveAdoption(s *adoptionSource) error {
	base, e := a.fs.dir("/var/lib/tam-edge/bootstrap", false, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer base.f.Close()
	entries, e := base.f.ReadDir(4096)
	if (e != nil && e != io.EOF) || len(entries) >= 4096 {
		return errBootstrap
	}
	for _, n := range entries {
		if !freshInstance(n.Name()) {
			continue
		}
		d, e := a.fs.dir(freshBase+n.Name(), false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		b, e := d.read("plan.json", 96<<10)
		var p freshPlan
		if e != nil || bootstrapClosedJSON(b, &p) != nil {
			d.f.Close()
			return errBootstrap
		}
		if p.Source != "" {
			old, e := loadAdoptionSource(d, &p)
			d.f.Close()
			if e != nil {
				return e
			}
			if old.Registration == s.Registration || old.Thumbprint == s.Thumbprint || (old.StateDevice == s.StateDevice && old.StateInode == s.StateInode) || old.State == s.State || old.Unit == s.Unit {
				return errBootstrap
			}
		} else {
			d.f.Close()
		}
	}
	return nil
}

func adoptionExistingLock(d *managedDir, n string) (*os.File, error) {
	h, e := d.open(n, syscall.O_RDONLY, 0)
	if e != nil {
		return nil, errBootstrap
	}
	st, e := h.Stat()
	if e != nil || st.Size() != 0 || st.Mode().Perm() != 0600 || syscall.Flock(int(h.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		h.Close()
		return nil, errBootstrap
	}
	return h, nil
}
func adoptionSameDir(d *managedDir, s *adoptionSource) bool {
	var st syscall.Stat_t
	return syscall.Fstat(int(d.f.Fd()), &st) == nil && uint64(st.Dev) == s.StateDevice && st.Ino == s.StateInode
}
func adoptionRetired(s *adoptionSource, id string) string {
	return filepath.Join(filepath.Dir(s.State), ".tam-retired-"+id)
}
func adoptionTombstone(id string) []byte {
	return []byte("TAM legacy source retired by adoption " + id + ". Preserve this tombstone and the durable service fence.\n")
}
func (c *adoptionAdmin) sourceDir(s *adoptionSource, id string) (*managedDir, bool, error) {
	retired := adoptionRetired(s, id)
	d, e := c.a.fs.dir(retired, false, c.a.fs.uid, 0700)
	if e == nil {
		if !adoptionSameDir(d, s) {
			d.f.Close()
			return nil, false, errBootstrap
		}
		return d, true, nil
	}
	if !os.IsNotExist(e) {
		return nil, false, errBootstrap
	}
	d, e = c.a.fs.dir(s.State, false, c.a.fs.uid, 0700)
	if e != nil {
		return nil, false, e
	}
	if !adoptionSameDir(d, s) {
		d.f.Close()
		return nil, false, errBootstrap
	}
	return d, false, nil
}

// Each copy has immutable intent and completion evidence. Publishing uses a new
// inode and fsync per file, and recovery compares exact bytes before reuse.
func (c *adoptionAdmin) transfer(ctx context.Context, d *managedDir, p *freshPlan, r *freshRecord, v *bootstrapImport) error {
	a := c.a
	control, e := a.fs.dir("/var/lib/tam-edge/control/"+p.Instance, false, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer control.f.Close()
	runtime, e := a.fs.dir("/var/lib/tam-edge/runtime/"+p.Instance, false, uint32(r.UID), 0700)
	if e != nil {
		return e
	}
	defer runtime.f.Close()
	evidence, e := a.fs.dir(freshBase+p.Instance+"/opaque-source", true, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer evidence.f.Close()
	var total int64
	for _, f := range v.inventory {
		total += f.Size
	}
	if c.space(control, total) != nil || c.space(runtime, total) != nil {
		return errBootstrap
	}
	for _, f := range v.inventory {
		if ctx.Err() != nil {
			return errBootstrap
		}
		if f.Name == lockFile {
			continue
		}
		dst := control
		name := f.Name
		if strings.HasPrefix(name, spoolDirName+"/") {
			dst, e = adoptionSpool(runtime, uint32(r.UID), a.fs.uid)
			if e != nil {
				return e
			}
			name = strings.TrimPrefix(name, spoolDirName+"/")
		} else if strings.HasPrefix(name, ".tmp-") {
			dst = evidence
		}
		op := freshHash([]byte(f.Name))
		intent := freshJSON(struct {
			Name, Hash string
			Size       int64
		}{f.Name, f.SHA256, f.Size})
		e = freshPublish(d, "copy-"+op+".intent", intent, 0600)
		if e == nil {
			e = a.point("copy-intent:" + f.Name)
		}
		if e == nil {
			e = adoptionPublish(dst, name, f.bytes, a.fs.uid, func(p string) error { return a.point("copy:" + f.Name + ":" + p) })
		}
		if e == nil {
			raw, er := dst.read(name, f.Size)
			if er != nil || !bytes.Equal(raw, f.bytes) {
				e = errBootstrap
			}
		}
		if dst != control && dst != evidence {
			dst.f.Close()
		}
		if e != nil {
			return e
		}
		if e = a.point("copied:" + f.Name); e != nil {
			return e
		}
		if e = freshPublish(d, "copy-"+op+".done", intent, 0600); e != nil {
			return e
		}
	}
	// Empty existing spools must remain present too.
	if v.spoolPresent {
		sp, e := adoptionSpool(runtime, uint32(r.UID), a.fs.uid)
		if e != nil {
			return e
		}
		sp.f.Close()
	}
	return nil
}

func (c *adoptionAdmin) retire(d *managedDir, s *adoptionSource, id string, retired bool) error {
	a := c.a
	parent, e := a.fs.dir(filepath.Dir(s.State), false, a.fs.uid, 0700)
	if e != nil {
		return e
	}
	defer parent.f.Close()
	if e = c.space(parent, 4<<20); e != nil {
		return e
	}
	if e = freshPublish(d, "retirement.intent", freshJSON(struct{ Device, Inode uint64 }{s.StateDevice, s.StateInode}), 0600); e != nil {
		return e
	}
	if e = a.point("retirement-intent"); e != nil {
		return e
	}
	if !retired {
		// Reopen immediately before rename; never rename a substituted source.
		probe, e := a.fs.dir(s.State, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		same := adoptionSameDir(probe, s)
		probe.f.Close()
		if !same {
			return errBootstrap
		}
		if e = syscall.Renameat(int(parent.f.Fd()), filepath.Base(s.State), int(parent.f.Fd()), filepath.Base(adoptionRetired(s, id))); e != nil {
			return e
		}
		if e = a.point("source-renamed"); e != nil {
			return e
		}
		if e = parent.f.Sync(); e != nil {
			return e
		}
	}
	if e = freshPublish(parent, filepath.Base(s.State), adoptionTombstone(id), 0600); e != nil {
		return e
	}
	if e = a.point("tombstone"); e != nil {
		return e
	}
	return freshPublish(d, "retirement.done", []byte(id), 0600)
}

func (c *adoptionAdmin) recover(ctx context.Context, instance, id string) error {
	a := c.a
	// Preparation creates no identity and grants no execution authorization.
	phase := ""
	armed := false
	e := a.transaction(instance, id, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		if _, e := loadAdoptionSource(d, p); e != nil {
			return e
		}
		j := bootstrapJournal{root: &bootstrapRoot{d.f, a.fs.uid}}
		t, e := j.load()
		if e != nil || t.ID != id || t.PlanSHA256 != r.Plan {
			return errBootstrap
		}
		phase = r.Phase
		armed = t.Armed
		return nil
	})
	if e != nil {
		return e
	}
	if !armed && phase != "prepared" {
		stopped, e := a.host.Stopped(ctx, instance)
		if e != nil || !stopped {
			return errBootstrap
		}
		if e = a.prepare(instance, id, true); e != nil {
			return e
		}
	}
	e = a.transaction(instance, id, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		s, e := loadAdoptionSource(d, p)
		if e != nil {
			return e
		}
		operation := "stop_intent"
		j := bootstrapJournal{root: &bootstrapRoot{d.f, a.fs.uid}, fault: func(point string) error {
			if e := a.point("adoption-journal:" + operation + ":" + point); e != nil {
				return e
			}
			return a.point("adoption-journal:" + point)
		}}
		t, e := j.load()
		if e != nil || t.ID != id || t.PlanSHA256 != r.Plan {
			return errBootstrap
		}
		marker := freshBase + instance + "/source-fence"
		// Even forward recovery verifies the permanent fence and source retirement;
		// it never copies initial bytes over an already-authoritative destination.
		if t.Armed {
			if t.Phase != bootstrapArmed {
				return errBootstrap
			}
			if e = c.source.Check(ctx, s, id, marker); e != nil {
				return e
			}
			src, retired, e := c.sourceDir(s, id)
			if e != nil {
				return e
			}
			src.f.Close()
			if !retired {
				return errBootstrap
			}
			parent, e := a.fs.dir(filepath.Dir(s.State), false, a.fs.uid, 0700)
			if e != nil {
				return e
			}
			b, e := parent.read(filepath.Base(s.State), 4096)
			parent.f.Close()
			if e != nil || !bytes.Equal(b, adoptionTombstone(id)) {
				return errBootstrap
			}
			return nil
		}
		stopped, e := a.host.Stopped(ctx, instance)
		if e != nil || !stopped {
			return errBootstrap
		}
		installer, e := a.fs.dir(filepath.Dir(s.Executable), false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		defer installer.f.Close()
		lease, e := adoptionExistingLock(installer, ".install.lock")
		if e != nil {
			return e
		}
		defer lease.Close()
		if e = c.space(installer, 4<<20); e != nil {
			return e
		}
		if t.Phase == bootstrapStaged {
			if e = j.transitionLeased(t, bootstrapStopIntent); e != nil {
				return e
			}
			t, e = j.load()
			if e != nil {
				return e
			}
		}
		if t.Phase == bootstrapStopIntent {
			if e = c.source.Fence(ctx, s, id, marker); e != nil {
				return e
			}
			operation = "source_fenced"
			if e = j.transitionLeased(t, bootstrapFenced); e != nil {
				return e
			}
			t, e = j.load()
			if e != nil {
				return e
			}
		}
		if e = c.source.Check(ctx, s, id, marker); e != nil {
			return e
		}
		src, retired, e := c.sourceDir(s, id)
		if e != nil {
			return e
		}
		defer src.f.Close()
		lock, e := adoptionExistingLock(src, lockFile)
		if e != nil {
			return e
		}
		defer lock.Close()
		v, e := inspectBootstrapImport(&bootstrapRoot{src.f, a.fs.uid}, p.Config.Audience)
		if e != nil || v.state.RegistrationID != s.Registration || v.state.KeyThumbprint != s.Thumbprint {
			return errBootstrap
		}
		digest := v.inventoryDigest()
		if t.Phase == bootstrapFenced {
			if retired {
				return errBootstrap
			}
			operation = "snapshotted"
			if e = j.bindSnapshotLeased(t, digest); e != nil {
				return e
			}
			t, e = j.load()
			if e != nil {
				return e
			}
		}
		if t.InventorySHA256 != digest {
			return errBootstrap
		}
		if t.Phase == bootstrapSnapshot {
			if retired {
				return errBootstrap
			}
			if e = c.transfer(ctx, d, p, r, v); e != nil {
				return e
			}
			operation = "transferred"
			if e = j.transitionLeased(t, bootstrapTransferred); e != nil {
				return e
			}
			t, e = j.load()
			if e != nil {
				return e
			}
		}
		if t.Phase != bootstrapTransferred {
			return errBootstrap
		}
		// Reconcile all copies even when the transferred commit preceded interruption.
		if e = c.transfer(ctx, d, p, r, v); e != nil {
			return e
		}
		if e = c.retire(d, s, id, retired); e != nil {
			return e
		}
		final, e := inspectBootstrapImport(&bootstrapRoot{src.f, a.fs.uid}, p.Config.Audience)
		if e != nil || final.inventoryDigest() != digest {
			return errBootstrap
		}
		if e = c.source.Check(ctx, s, id, marker); e != nil {
			return e
		}
		if ctx.Err() != nil {
			return errBootstrap
		}
		if e = a.point("before-adoption-arm"); e != nil {
			return e
		}
		operation = "startup_armed"
		return j.transitionLeased(t, bootstrapArmed)
	})
	if e != nil {
		return e
	}
	return a.activateMode(ctx, instance, id, true)
}

func (c *adoptionAdmin) status(ctx context.Context, instance, id string) (freshStatus, error) {
	out := freshStatus{Format: 1, Command: "adoption-status", Instance: instance, PlanID: id, Network: "unverified", StatePreserved: true, Next: "adoption-recover; source must remain fenced; integrity conflicts require administrator repair"}
	armed := false
	e := c.a.transaction(instance, id, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		if _, e := loadAdoptionSource(d, p); e != nil {
			return e
		}
		j := bootstrapJournal{root: &bootstrapRoot{d.f, c.a.fs.uid}}
		t, e := j.load()
		if e != nil || t.ID != id || t.PlanSHA256 != r.Plan {
			return errBootstrap
		}
		out.Phase = string(t.Phase)
		out.Authority = string(t.Authority)
		if t.Phase != bootstrapStaged && t.Phase != bootstrapStopIntent {
			s, e := loadAdoptionSource(d, p)
			if e != nil {
				return e
			}
			if c.source.Check(ctx, s, id, freshBase+instance+"/source-fence") != nil {
				out.Phase = "repair_required"
				out.Next = "administrator repair required; preserve durable authority and source fence"
				return nil
			}
		}
		if t.Armed {
			s, er := loadAdoptionSource(d, p)
			if er != nil {
				return er
			}
			src, retired, er := c.sourceDir(s, id)
			if er == nil {
				src.f.Close()
			}
			valid := er == nil && retired
			if valid {
				parent, er := c.a.fs.dir(filepath.Dir(s.State), false, c.a.fs.uid, 0700)
				if er != nil {
					valid = false
				} else {
					b, er := parent.read(filepath.Base(s.State), 4096)
					parent.f.Close()
					valid = er == nil && bytes.Equal(b, adoptionTombstone(id))
				}
			}
			if !valid {
				out.Phase = "repair_required"
				out.Next = "administrator repair required; preserve durable authority and source retirement"
				return nil
			}
		}
		armed = t.Armed
		return nil
	})
	if e != nil {
		// Ordinary leases refuse an abandoned plan; report it without reviving it.
		switch c.abandonState(instance, id) {
		case "abandoned":
			return freshStatus{Format: 1, Command: "adoption-status", Instance: instance, PlanID: id, Phase: "abandoned", Authority: string(bootstrapSource), Network: "unverified", StatePreserved: true, Next: "none; never-prepared plan archived, source unchanged; a corrected plan may be staged"}, nil
		case "abandon_pending":
			return freshStatus{Format: 1, Command: "adoption-status", Instance: instance, PlanID: id, Phase: "abandon_pending", Authority: string(bootstrapSource), Network: "unverified", StatePreserved: true, Next: "adoption-abandon-staged with the same instance and plan"}, nil
		}
	}
	if e == nil && armed {
		ready, er := c.a.host.Ready(ctx, instance)
		out.LocalReady = er == nil && ready
		if out.LocalReady {
			out.Phase = "local_ready"
			out.Next = "Center acceptance remains unverified"
		}
	}
	return out, e
}

// Root creates a private temporary inode, changes its owner before publication,
// syncs it, then renames under the transaction lease. Existing files must match.
func adoptionPublish(d *managedDir, n string, b []byte, rootUID uint32, point func(string) error) error {
	old, e := d.read(n, int64(len(b)))
	if e == nil {
		if !bytes.Equal(old, b) {
			return errBootstrap
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	if e = diskReserve(d, int64(len(b))); e != nil {
		return e
	}
	tmp := randomName()
	writer := &managedDir{d.f, rootUID}
	h, e := writer.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer h.Close()
	if e = point("before-write"); e != nil {
		return e
	}
	if _, e = h.Write(b); e != nil {
		return e
	}
	if e = h.Chmod(0600); e != nil {
		return e
	}
	if d.uid != rootUID {
		if e = h.Chown(int(d.uid), int(d.uid)); e != nil {
			return e
		}
	}
	if e = point("before-file-sync"); e != nil {
		return e
	}
	if e = h.Sync(); e != nil {
		return e
	}
	if e = point("before-rename"); e != nil {
		return e
	}
	if e = syscall.Renameat(int(d.f.Fd()), tmp, int(d.f.Fd()), n); e != nil {
		return e
	}
	if e = point("before-directory-sync"); e != nil {
		return e
	}
	if e = d.f.Sync(); e != nil {
		return e
	}
	return point("after-directory-sync")
}

func adoptionSpool(parent *managedDir, owner, rootUID uint32) (*managedDir, error) {
	fd, e := syscall.Openat(int(parent.f.Fd()), "spool", syscall.O_RDONLY|syscall.O_NOATIME|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if os.IsNotExist(e) {
		if e = syscall.Mkdirat(int(parent.f.Fd()), "spool", 0700); e != nil {
			return nil, e
		}
		fd, e = syscall.Openat(int(parent.f.Fd()), "spool", syscall.O_RDONLY|syscall.O_NOATIME|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e == nil && owner != rootUID {
			e = syscall.Fchown(fd, int(owner), int(owner))
		}
		if e == nil {
			e = syscall.Fsync(fd)
		}
		if e == nil {
			e = parent.f.Sync()
		}
	}
	if e != nil {
		if fd >= 0 {
			syscall.Close(fd)
		}
		return nil, e
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != owner || st.Mode&07777 != 0700 {
		syscall.Close(fd)
		return nil, errBootstrap
	}
	return &managedDir{os.NewFile(uintptr(fd), "spool"), owner}, nil
}

func (c *adoptionAdmin) space(d *managedDir, n int64) error {
	if c.reserve != nil {
		return c.reserve(d, n)
	}
	return diskReserve(d, n)
}
func adoptionLocations(state, exe string) bool {
	if !adoptionSafePath(state) || !adoptionSafePath(exe) {
		return false
	}
	overlaps := func(a, b string) bool { return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") }
	for _, p := range []string{"/var/lib/tam-edge", "/opt/tam-edge", "/etc/tam-edge", "/usr/libexec", "/etc/systemd"} {
		if overlaps(state, p) || overlaps(filepath.Dir(exe), p) {
			return false
		}
	}
	return !overlaps(state, filepath.Dir(exe))
}
