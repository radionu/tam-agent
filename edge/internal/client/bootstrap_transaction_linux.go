//go:build linux

package client

import (
	"encoding/json"
	"os"
	"syscall"
)

type bootstrapPhase string

const (
	bootstrapStaged      bootstrapPhase = "staged"
	bootstrapStopIntent  bootstrapPhase = "stop_intent"
	bootstrapFenced      bootstrapPhase = "source_fenced"
	bootstrapSnapshot    bootstrapPhase = "snapshotted"
	bootstrapTransferred bootstrapPhase = "transferred"
	bootstrapArmed       bootstrapPhase = "startup_armed"
	bootstrapReady       bootstrapPhase = "local_ready"
	bootstrapAborted     bootstrapPhase = "aborted"
	bootstrapRepair      bootstrapPhase = "repair_required"
	bootstrapRemoved     bootstrapPhase = "removed"
)

type bootstrapAuthority string

const (
	bootstrapSource      bootstrapAuthority = "source"
	bootstrapDestination bootstrapAuthority = "destination"
)

type bootstrapTransaction struct {
	Format          int                `json:"format"`
	ID              string             `json:"id"`
	PlanSHA256      string             `json:"plan_sha256"`
	InventorySHA256 string             `json:"inventory_sha256"`
	Phase           bootstrapPhase     `json:"phase"`
	Authority       bootstrapAuthority `json:"authority"`
	// Armed remains true through repair/removal. It can never be cleared.
	Armed    bool   `json:"armed"`
	Revision uint64 `json:"revision"`
}

func (t bootstrapTransaction) valid() bool {
	if t.Format != 1 || !uuidV4.MatchString(t.ID) || !bootstrapHash.MatchString(t.PlanSHA256) || t.Revision > 64 {
		return false
	}
	if t.Armed != (t.Authority == bootstrapDestination) || (!t.Armed && t.Authority != bootstrapSource) {
		return false
	}
	bound := bootstrapHash.MatchString(t.InventorySHA256)
	if t.InventorySHA256 != "" && !bound {
		return false
	}
	switch t.Phase {
	case bootstrapStaged, bootstrapStopIntent, bootstrapFenced:
		return !t.Armed && !bound
	case bootstrapSnapshot, bootstrapTransferred:
		return !t.Armed && bound
	case bootstrapAborted:
		return !t.Armed
	case bootstrapArmed, bootstrapReady, bootstrapRemoved:
		return t.Armed && bound
	case bootstrapRepair:
		return !t.Armed || bound
	}
	return false
}
func (t bootstrapTransaction) advance(p bootstrapPhase) (bootstrapTransaction, error) {
	if !t.valid() {
		return t, errBootstrap
	}
	edges := map[bootstrapPhase]bootstrapPhase{bootstrapStaged: bootstrapStopIntent, bootstrapStopIntent: bootstrapFenced, bootstrapSnapshot: bootstrapTransferred, bootstrapTransferred: bootstrapArmed, bootstrapArmed: bootstrapReady, bootstrapReady: bootstrapRemoved}
	terminal := t.Phase == bootstrapRepair || t.Phase == bootstrapRemoved || t.Phase == bootstrapAborted
	allowed := !terminal && (edges[t.Phase] == p || p == bootstrapRepair || (p == bootstrapAborted && !t.Armed) || (p == bootstrapRemoved && t.Armed))
	if !allowed {
		return t, errBootstrap
	}
	t.Phase = p
	t.Revision++
	if p == bootstrapArmed {
		t.Armed = true
		t.Authority = bootstrapDestination
	}
	if !t.valid() {
		return t, errBootstrap
	}
	return t, nil
}

// bootstrapJournal is a model store, not a service authorization adapter. The
// private directory must be dedicated to one transaction. flock serializes
// cooperating writers on the existing directory inode without a lock file.
type bootstrapJournal struct {
	root  *bootstrapRoot
	fault func(string) error
}

func (j *bootstrapJournal) load() (bootstrapTransaction, error) {
	var t bootstrapTransaction
	b, e := j.root.read("transaction.json", 16<<10)
	if e != nil || requiredObject(b.bytes, []string{"format", "id", "plan_sha256", "inventory_sha256", "phase", "authority", "armed", "revision"}) != nil || bootstrapClosedJSON(b.bytes, &t) != nil || !t.valid() {
		return t, errBootstrap
	}
	return t, nil
}
func (j *bootstrapJournal) create(t bootstrapTransaction) error {
	if !t.valid() || t.Phase != bootstrapStaged || t.Revision != 0 {
		return errBootstrap
	}
	return j.locked(func() error {
		names, e := j.root.names(128)
		if e != nil {
			return e
		}
		for _, n := range names {
			if n == "transaction.json" {
				return errBootstrap
			}
		}
		return j.persist(t)
	})
}
func (j *bootstrapJournal) transition(expected bootstrapTransaction, p bootstrapPhase) error {
	return j.locked(func() error { return j.transitionLeased(expected, p) })
}

// transitionLeased requires the caller to hold the same directory flock through
// freshAdmin.transaction. Reacquiring it on another description would fail busy.
func (j *bootstrapJournal) transitionLeased(expected bootstrapTransaction, p bootstrapPhase) error {
	current, e := j.load()
	if e != nil || current != expected {
		return errBootstrap
	}
	next, e := current.advance(p)
	if e != nil {
		return e
	}
	return j.persist(next)
}

// bindSnapshot commits the final externally fenced/locked inventory exactly once.
// The caller must establish those source prerequisites; this store does not stop writers.
func (j *bootstrapJournal) bindSnapshot(expected bootstrapTransaction, digest string) error {
	return j.locked(func() error { return j.bindSnapshotLeased(expected, digest) })
}

// bindSnapshotLeased has the same directory-lease prerequisite.
func (j *bootstrapJournal) bindSnapshotLeased(expected bootstrapTransaction, digest string) error {
	current, e := j.load()
	if e != nil || current != expected || current.Phase != bootstrapFenced || !bootstrapHash.MatchString(digest) {
		return errBootstrap
	}
	current.InventorySHA256 = digest
	current.Phase = bootstrapSnapshot
	current.Revision++
	if !current.valid() {
		return errBootstrap
	}
	return j.persist(current)
}
func (j *bootstrapJournal) locked(fn func() error) error {
	// Each attempt uses an independent open description: flock on a shared
	// description would not serialize concurrent goroutines using this store.
	fd, e := syscall.Openat(int(j.root.f.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOATIME|syscall.O_CLOEXEC, 0)
	if e != nil {
		return errBootstrap
	}
	defer syscall.Close(fd)
	if syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errBootstrap
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	return fn()
}
func (j *bootstrapJournal) point(s string) error {
	if j.fault != nil {
		return j.fault(s)
	}
	return nil
}

// On any error, callers must reload/reconcile before acting. In particular a
// directory-sync failure after rename is an uncertain commit, never an abort.
func (j *bootstrapJournal) persist(t bootstrapTransaction) error {
	if j.root.uid != uint32(os.Geteuid()) {
		return errBootstrap
	}
	b, e := json.Marshal(t)
	if e != nil {
		return errBootstrap
	}
	n := randomName()
	fd, e := syscall.Openat(int(j.root.f.Fd()), n, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return errBootstrap
	}
	f := os.NewFile(uintptr(fd), n)
	defer f.Close()
	// Keep interrupted temp files as recovery evidence; only successful commits
	// consume their temp inode by rename.
	if e = f.Chmod(0600); e != nil {
		return errBootstrap
	}
	if e = j.point("before_write"); e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		return errBootstrap
	}
	if e = j.point("before_file_sync"); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return errBootstrap
	}
	if e = j.point("before_rename"); e != nil {
		return e
	}
	if e = syscall.Renameat(int(j.root.f.Fd()), n, int(j.root.f.Fd()), "transaction.json"); e != nil {
		return errBootstrap
	}
	if e = j.point("before_directory_sync"); e != nil {
		return e
	}
	if e = j.root.f.Sync(); e != nil {
		return errBootstrap
	}
	return j.point("after_directory_sync")
}
