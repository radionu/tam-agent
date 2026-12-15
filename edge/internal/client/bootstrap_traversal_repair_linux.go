//go:build linux

package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Traversal repair handles exactly one proven post-cutover failure: a shared
// /var/lib/tam-edge created 0700 by the RC2 bootstrap downloader, so the
// unprivileged runtime could not reach its private leaf and the supervisor's
// initial start ended in repair_required. It is not a generic journal repair or
// rollback: destination authority, identity, counters, spool, highwaters and the
// retired source stay untouched; only that parent's mode and the one exact
// initial-start journal state move forward.
const (
	traversalCommand = "adoption-repair-traversal"
	traversalReason  = "initial runtime readiness failed"
	traversalParent  = "/var/lib/tam-edge"
	traversalIntent  = "traversal-repair.intent"
	traversalDone    = "traversal-repair.done"
	traversalBefore  = 0700
	traversalAfter   = 0755
)

// The record is deterministic for one plan and one failed start, so a resumed
// command republishes identical bytes. Boot/StartTick identify that start.
type traversalRepair struct {
	Format        int    `json:"format"`
	Command       string `json:"command"`
	Instance      string `json:"instance"`
	PlanID        string `json:"plan_id"`
	PlanSHA256    string `json:"plan_sha256"`
	Inventory     string `json:"inventory_sha256"`
	ConfigSHA256  string `json:"config_sha256"`
	ReleaseDigest string `json:"release_digest"`
	UID           int    `json:"uid"`
	GID           int    `json:"gid"`
	ParentDevice  uint64 `json:"parent_device"`
	ParentInode   uint64 `json:"parent_inode"`
	ModeBefore    uint32 `json:"mode_before"`
	ModeAfter     uint32 `json:"mode_after"`
	Reason        string `json:"reason"`
	Boot          string `json:"boot"`
	StartTick     int64  `json:"start_tick"`
}

// Optional host capabilities. The repair refuses when either is unavailable;
// neither may create an account or start a unit.
type traversalHost interface {
	VerifyAccount(string, int, int) error
	ResetFailed(context.Context, string) error
}

// traversalJournal is the exact supervisor journal of an initial cutover start
// that never reached readiness (failed) or of that start after repair.
func traversalJournal(p *freshPlan, version, boot string, tick int64, failed bool) managedJournal {
	j := managedJournal{Format: 1, Phase: "idle", Current: p.Release, Highest: version, HighestDigest: p.Release.Digest, Generation: p.ID, Boot: boot, StartTick: tick}
	if failed {
		j.Phase = "repair_required"
		j.Error = traversalReason
	}
	return j
}

func (c *adoptionAdmin) repairTraversal(ctx context.Context, instance, id string) error {
	a := c.a
	host, ok := a.host.(traversalHost)
	if !ok {
		return errBootstrap
	}
	e := a.transaction(instance, id, func(d *managedDir, p *freshPlan, r *freshRecord) error {
		s, e := loadAdoptionSource(d, p)
		if e != nil {
			return e
		}
		j := bootstrapJournal{root: &bootstrapRoot{d.f, a.fs.uid}}
		t, e := j.load()
		if e != nil || t.ID != id || t.PlanSHA256 != r.Plan || !t.Armed || t.Authority != bootstrapDestination || t.Phase != bootstrapArmed || r.Phase != "startup_armed" {
			return errBootstrap
		}
		// The retired legacy source stays fenced and is never touched or restarted.
		if e = c.armedSource(ctx, s, id, instance); e != nil {
			return e
		}
		cfg := p.Config
		cfg.UID = r.UID
		cfg.GID = r.GID
		cfg.BootstrapPlan = r.Plan
		configs, e := a.fs.dir("/etc/tam-edge/instances", false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		raw, e := configs.read(instance+".json", 8192)
		configs.f.Close()
		if e != nil || !bytes.Equal(raw, freshJSON(cfg)) {
			return errBootstrap
		}
		if e = host.VerifyAccount("tam-edge-"+instance, r.UID, r.GID); e != nil {
			return errBootstrap
		}
		if e = a.unitConflicts(instance); e != nil {
			return e
		}
		if e = a.installedGlobals(d, p, true); e != nil {
			return e
		}
		m, digest, e := verifyRuntimeManifest(p.Release.Manifest, p.Release.Signature, mustFreshTrust(cfg.PublisherKeys))
		if e != nil || digest != p.Release.Digest {
			return errBootstrap
		}
		want := traversalRepair{Format: 1, Command: traversalCommand, Instance: instance, PlanID: id, PlanSHA256: r.Plan, Inventory: t.InventorySHA256, ConfigSHA256: freshHash(raw), ReleaseDigest: p.Release.Digest, UID: r.UID, GID: r.GID, ModeBefore: traversalBefore, ModeAfter: traversalAfter, Reason: traversalReason}
		intent, intentErr := c.traversalRecord(d, traversalIntent)
		done, doneErr := c.traversalRecord(d, traversalDone)
		if (intentErr != nil && !os.IsNotExist(intentErr)) || (doneErr != nil && !os.IsNotExist(doneErr)) || (doneErr == nil && intentErr != nil) {
			return errBootstrap
		}
		if doneErr == nil && !bytes.Equal(freshJSON(done), freshJSON(intent)) {
			return errBootstrap
		}
		parent, mode, e := traversalInspect(a.fs, r.UID)
		if e != nil {
			return e
		}
		defer parent.f.Close()
		var pst syscall.Stat_t
		if syscall.Fstat(int(parent.f.Fd()), &pst) != nil {
			return errBootstrap
		}
		want.ParentDevice = uint64(pst.Dev)
		want.ParentInode = pst.Ino
		if intentErr == nil {
			want.Boot = intent.Boot
			want.StartTick = intent.StartTick
			if !bytes.Equal(freshJSON(intent), freshJSON(want)) {
				return errBootstrap
			}
		}
		control, e := a.fs.dir("/var/lib/tam-edge/control/"+instance, false, a.fs.uid, 0700)
		if e != nil {
			return e
		}
		defer control.f.Close()
		if doneErr == nil {
			// Completed: only re-prove the repaired layout, then resume activation.
			// A later, different readiness failure is not this repair's to clear.
			if mode != traversalAfter {
				return errBootstrap
			}
			if e = traversalLeaf(a.fs, instance, r.UID); e != nil {
				return e
			}
			jr, e := control.read("journal.json", 65536)
			var cur managedJournal
			if e != nil || closedJSON(jr, &cur) != nil || cur.Phase == "repair_required" {
				return errBootstrap
			}
			return nil
		}
		// Both units must be provably stopped; the supervisor control lock then
		// excludes a supervisor start for the rest of the mutation.
		stopped, e := a.host.Stopped(ctx, instance)
		if e != nil || !stopped {
			return errBootstrap
		}
		lock, e := control.lock("control.lock")
		if e != nil {
			return e
		}
		defer lock.Close()
		releases, e := a.fs.dir("/opt/tam-edge/releases", false, a.fs.uid, 0755)
		if e != nil {
			return e
		}
		defer releases.f.Close()
		links, e := a.fs.dir("/opt/tam-edge/instances/"+instance, false, a.fs.uid, 0755)
		if e != nil {
			return e
		}
		defer links.f.Close()
		// The broker loader re-verifies enrolled identity, key binding, highwater
		// bounds and the signed installed release bytes, read-only.
		b := managedBroker{cfg: cfg, control: control, releases: releases, trust: mustFreshTrust(cfg.PublisherKeys)}
		if e = b.load(); e != nil || b.j.Current.Digest != p.Release.Digest {
			return errBootstrap
		}
		if link, e := readlinkAt(int(links.f.Fd()), "current"); e == nil {
			if link != releases.f.Name()+"/"+releaseName(p.Release) {
				return errBootstrap
			}
		} else if !os.IsNotExist(e) {
			return errBootstrap
		}
		jr, e := control.read("journal.json", 65536)
		var cur managedJournal
		if e != nil || closedJSON(jr, &cur) != nil {
			return errBootstrap
		}
		if intentErr != nil {
			// First run: only the exact failed initial start under the exact 0700
			// parent is the proven condition. Everything else refuses unchanged.
			if mode != traversalBefore || cur.Boot == "" || cur.StartTick <= 0 {
				return errBootstrap
			}
			want.Boot = cur.Boot
			want.StartTick = cur.StartTick
		}
		failed := freshJSON(traversalJournal(p, m.Version, want.Boot, want.StartTick, true))
		repaired := freshJSON(traversalJournal(p, m.Version, want.Boot, want.StartTick, false))
		now := freshJSON(cur)
		if !bytes.Equal(now, failed) && !bytes.Equal(now, repaired) {
			return errBootstrap
		}
		// The parent is changed before the journal, so a repaired journal under
		// a still-private parent is not a state this command produced.
		if bytes.Equal(now, repaired) && mode != traversalAfter {
			return errBootstrap
		}
		// The instance leaf keeps its exact owner and private mode in every state.
		leaf, e := a.fs.dir("/var/lib/tam-edge/runtime/"+instance, false, uint32(r.UID), 0700)
		if e != nil {
			return errBootstrap
		}
		leaf.f.Close()
		if e = host.ResetFailed(ctx, instance); e != nil {
			return errBootstrap
		}
		if e = a.point("traversal-verified"); e != nil {
			return e
		}
		if e = freshPublish(d, traversalIntent, freshJSON(want), 0600); e != nil {
			return e
		}
		if e = a.point("traversal-intent"); e != nil {
			return e
		}
		if mode == traversalBefore {
			if e = traversalWiden(a.fs, parent, want); e != nil {
				return e
			}
		}
		if e = a.point("traversal-parent"); e != nil {
			return e
		}
		if e = traversalLeaf(a.fs, instance, r.UID); e != nil {
			return e
		}
		if !bytes.Equal(now, repaired) {
			if e = control.write("journal.json", repaired, 0600); e != nil {
				return e
			}
		}
		if e = a.point("traversal-journal"); e != nil {
			return e
		}
		return freshPublish(d, traversalDone, freshJSON(want), 0600)
	})
	if e != nil {
		return e
	}
	if e = a.point("traversal-done"); e != nil {
		return e
	}
	// Same forward activation as adoption-recover; destination authority only.
	return a.activateMode(ctx, instance, id, true)
}

// armedSource re-proves the permanent fence, the retired source directory and
// its exact tombstone. It never reads or changes source state.
func (c *adoptionAdmin) armedSource(ctx context.Context, s *adoptionSource, id, instance string) error {
	a := c.a
	if e := c.source.Check(ctx, s, id, freshBase+instance+"/source-fence"); e != nil {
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

func (c *adoptionAdmin) traversalRecord(d *managedDir, n string) (traversalRepair, error) {
	var v traversalRepair
	h, e := d.open(n, syscall.O_RDONLY, 0)
	if e != nil {
		return v, e
	}
	st, e := h.Stat()
	h.Close()
	if e != nil || st.Mode().Perm() != 0600 {
		return v, errBootstrap
	}
	b, e := d.read(n, 4096)
	if e != nil || bootstrapClosedJSON(b, &v) != nil {
		return v, errBootstrap
	}
	return v, nil
}

// traversalWalk opens path below the root capability without following links.
// Every component must be owned by the root capability and not group/other
// writable; every component before the last must already be traversable by an
// unprivileged account. Callers inspect the returned descriptor's own mode.
func traversalWalk(fs freshFS, path string) (*managedDir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errBootstrap
	}
	fd, e := syscall.Openat(int(fs.root.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errBootstrap
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, n := range parts {
		next, e := syscall.Openat(fd, n, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Uid != fs.uid || st.Mode&0022 != 0 || (i < len(parts)-1 && st.Mode&0001 == 0) {
			syscall.Close(fd)
			return nil, errBootstrap
		}
	}
	return &managedDir{os.NewFile(uintptr(fd), path), fs.uid}, nil
}

// traversalACL refuses POSIX ACLs, which could grant access the mode bits do not
// show (or deny what they show). Filesystems without ACL support have none.
func traversalACL(fd int) error {
	buf := make([]byte, 256)
	for _, n := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		_, e := syscall.Getxattr("/proc/self/fd/"+fmtInt(fd), n, buf)
		if e == syscall.ENODATA || e == syscall.EOPNOTSUPP {
			continue
		}
		return errBootstrap
	}
	return nil
}

// traversalInspect proves the shared parent is exactly the managed layout,
// with no unknown or exposed entries, before its mode may change. It returns
// the parent's current mode, which must be the defect (0700) or the repair (0755).
func traversalInspect(fs freshFS, uid int) (*managedDir, uint32, error) {
	parent, e := traversalWalk(fs, traversalParent)
	if e != nil {
		return nil, 0, errBootstrap
	}
	fail := func() (*managedDir, uint32, error) { parent.f.Close(); return nil, 0, errBootstrap }
	var st syscall.Stat_t
	if syscall.Fstat(int(parent.f.Fd()), &st) != nil || traversalACL(int(parent.f.Fd())) != nil {
		return fail()
	}
	mode := st.Mode & 07777
	if mode != traversalBefore && mode != traversalAfter {
		return fail()
	}
	names, e := parent.f.Readdirnames(-1)
	if e != nil {
		return fail()
	}
	// Exact layout: private roots stay 0700; shared roots are 0755 with only
	// private per-instance children. bootstrap-downloads is optional.
	expected := map[string]uint32{"bootstrap": 0700, "bootstrap-downloads": 0700, "control": 0755, "runtime": 0755, "staging": 0700}
	seen := map[string]bool{}
	for _, n := range names {
		want, ok := expected[n]
		if !ok {
			return fail()
		}
		seen[n] = true
		child, e := traversalChild(int(parent.f.Fd()), n, int64(fs.uid), want)
		if e != nil {
			return fail()
		}
		// Shared children become reachable too: each entry must be a private
		// directory (control: root-owned; runtime: its instance account).
		e = nil
		if want == 0755 {
			var inner []string
			inner, e = child.Readdirnames(-1)
			for _, x := range inner {
				if e != nil {
					break
				}
				owner := int64(fs.uid)
				if n == "runtime" {
					owner = -1 // each leaf belongs to its own instance account
				}
				var leaf *os.File
				if leaf, e = traversalChild(int(child.Fd()), x, owner, 0700); e == nil {
					leaf.Close()
				}
			}
		}
		child.Close()
		if e != nil {
			return fail()
		}
	}
	for _, n := range []string{"bootstrap", "control", "runtime", "staging"} {
		if !seen[n] {
			return fail()
		}
	}
	return parent, mode, nil
}

func traversalChild(dir int, n string, owner int64, mode uint32) (*os.File, error) {
	fd, e := syscall.Openat(dir, n, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errBootstrap
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || (owner >= 0 && int64(st.Uid) != owner) || st.Mode&07777 != mode || traversalACL(fd) != nil {
		syscall.Close(fd)
		return nil, errBootstrap
	}
	return os.NewFile(uintptr(fd), n), nil
}

// traversalLeaf proves an unprivileged instance account (never the root owner
// of the shared tree, never in its group) can reach its private runtime leaf:
// every shared ancestor grants other-execute and the leaf is its own 0700.
// Owner bits are deliberately ignored for ancestors, so a fixture whose test
// account owns the whole tree still observes a 0700 parent as a refusal.
func traversalLeaf(fs freshFS, instance string, uid int) error {
	parent, e := traversalWalk(fs, "/var/lib/tam-edge/runtime")
	if e != nil {
		return errBootstrap
	}
	defer parent.f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(parent.f.Fd()), &st) != nil || st.Mode&0001 == 0 {
		return errBootstrap
	}
	fd, e := syscall.Openat(int(parent.f.Fd()), instance, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return errBootstrap
	}
	defer syscall.Close(fd)
	if syscall.Fstat(fd, &st) != nil || int(st.Uid) != uid || st.Mode&07777 != 0700 {
		return errBootstrap
	}
	return nil
}

// traversalWiden re-proves the exact inode recorded in the intent, then sets
// the managed shared mode and syncs it and its parent.
func traversalWiden(fs freshFS, parent *managedDir, want traversalRepair) error {
	var st, named syscall.Stat_t
	if syscall.Fstat(int(parent.f.Fd()), &st) != nil || uint64(st.Dev) != want.ParentDevice || st.Ino != want.ParentInode || st.Uid != fs.uid || st.Mode&07777 != traversalBefore {
		return errBootstrap
	}
	// The path must still name the held inode immediately before the change.
	again, e := traversalWalk(fs, traversalParent)
	if e != nil {
		return errBootstrap
	}
	e = syscall.Fstat(int(again.f.Fd()), &named)
	again.f.Close()
	if e != nil || named.Dev != st.Dev || named.Ino != st.Ino {
		return errBootstrap
	}
	if e := syscall.Fchmod(int(parent.f.Fd()), traversalAfter); e != nil {
		return e
	}
	if e := parent.f.Sync(); e != nil {
		return e
	}
	up, e := traversalWalk(fs, filepath.Dir(traversalParent))
	if e != nil {
		return errBootstrap
	}
	defer up.f.Close()
	return up.f.Sync()
}

// VerifyAccount checks the exact static instance account without creating it.
func (h freshSystemHost) VerifyAccount(name string, uid, gid int) error {
	h.verifying = true
	return h.Account(name, uid, gid)
}

// ResetFailed clears only the failed state (and its start-rate counter) of the
// two instance units after they were proven stopped. It starts nothing.
func (h freshSystemHost) ResetFailed(ctx context.Context, instance string) error {
	for _, unit := range []string{"tam-edge@" + instance + ".service", "tam-edge-supervisor@" + instance + ".service"} {
		loaded, e := h.control(ctx, "list-units", "--all", "--plain", "--no-legend", "--no-pager", unit)
		if e != nil {
			return e
		}
		if loaded == "" {
			continue
		}
		state, e := h.control(ctx, "show", "--property=ActiveState", "--value", unit)
		if e != nil {
			return e
		}
		if state == "failed" {
			if _, e = h.control(ctx, "reset-failed", unit); e != nil {
				return e
			}
		}
	}
	return nil
}

var _ traversalHost = freshSystemHost{}
