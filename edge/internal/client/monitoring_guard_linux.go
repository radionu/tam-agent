//go:build linux

package client

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sync"
	"syscall"
	"time"
)

// Monitoring write-ahead guard (F12-S4H2A, contract F12-S4H2 §4).
//
// A protected monitoring cycle durably creates monitoringGuardName in the
// private control directory BEFORE its first protected mutation or network
// send, and removes it only after every step of the cycle ended with a
// certain outcome. A crash or an uncertain step anywhere inside the cycle
// therefore leaves a guard that any later presence check sees as held.
//
// It never clears or reclassifies a guard it did not write in this handle's
// current cycle, and it offers no release, reset or recovery operation
// (Gate R). The sole adoption is adoptMonitoringActivationGuard (F12-S4H2C,
// contract §3.2): the explicit offline activation resume may take over a
// validated op=activate guard of its own binding; nothing else adopts.
//
// Exclusivity is the caller's: a guard is taken only by a process holding
// the instance's control lock and only by one cycle at a time, so the guard
// file needs no lock of its own.

const (
	monitoringGuardName      = "monitoring-guard.json"
	monitoringActivationName = "monitoring-activation.json" // reserved; written by a later slice
	monitoringGuardFormat    = 1
	monitoringGuardMax       = 1024 // bytes of the guard file
	monitoringGuardDepth     = 1

	monitoringGuardOpActivate = "activate"
	monitoringGuardOpConfig   = "config"
	monitoringGuardOpReserve  = "reserve"
	monitoringGuardOpSend     = "send"
	monitoringGuardOpContinue = "continue"

	// Reasons of a held handle. Every one is sticky for the handle.
	monitoringGuardHeldPresent   = "guard_present"             // an entry already exists under the name
	monitoringGuardHeldUncertain = "guard_establish_uncertain" // the guard may be visible or not durable
	monitoringGuardHeldClear     = "guard_clear_failed"        // the guard may still be visible
	monitoringGuardHeldRetained  = "guard_retained"            // the cycle did not end certain
)

var (
	// errMonitoringGuardNotEstablished: certainly no guard was published (the
	// failure happened before linkat). No protected step may run; the handle
	// stays usable and a later cycle may try again.
	errMonitoringGuardNotEstablished = errors.New("monitoring guard: not established")
	// errMonitoringGuardHeld: the handle is held for good. No protected step
	// may run in this process.
	errMonitoringGuardHeld = errors.New("monitoring guard: held")
	// errMonitoringGuardUsage: a caller fault; nothing was read or written.
	errMonitoringGuardUsage = errors.New("monitoring guard: invalid use")

	mwGuardMembers = []string{"at", "device_id", "format", "nonce", "op", "pid", "registration_id", "report_id", "report_seq"}
	mwGuardOps     = []string{monitoringGuardOpActivate, monitoringGuardOpConfig, monitoringGuardOpReserve, monitoringGuardOpSend, monitoringGuardOpContinue}
	mwGuardNonce   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// monitoringGuardRecord is the content of a guard file (closed JSON format
// 1). ReportID/ReportSeq are set for the send and continue operations only.
// AtMs and PID are informational and never used for a decision.
type monitoringGuardRecord struct {
	Binding   reportOutboxBinding
	Op        string
	ReportID  string
	ReportSeq int64
	Nonce     string
	AtMs      int64
	PID       int64
}

func monitoringGuardNeedsHead(op string) bool {
	return op == monitoringGuardOpSend || op == monitoringGuardOpContinue
}

func encodeMonitoringGuard(r monitoringGuardRecord) ([]byte, error) {
	at, ok := mwFormatTime(r.AtMs)
	if !ok {
		return nil, errors.New("monitoring guard: time out of range")
	}
	m := map[string]any{
		"at": at, "device_id": r.Binding.DeviceID, "format": mwNumber(monitoringGuardFormat), "nonce": r.Nonce,
		"op": r.Op, "pid": mwNumber(r.PID), "registration_id": r.Binding.RegistrationID, "report_id": nil, "report_seq": nil,
	}
	if monitoringGuardNeedsHead(r.Op) {
		m["report_id"], m["report_seq"] = r.ReportID, mwNumber(r.ReportSeq)
	}
	if !mwValidUTF8(m) {
		return nil, errors.New("monitoring guard: invalid UTF-8")
	}
	data := mwCanonical(m)
	back, err := decodeMonitoringGuard(data, r.Binding)
	if err != nil {
		return nil, fmt.Errorf("monitoring guard: refusing to write invalid guard: %w", err)
	}
	if back != r {
		return nil, errors.New("monitoring guard: refusing to write a guard that does not read back equal")
	}
	return data, nil
}

// decodeMonitoringGuard applies the closed schema of the guard file and its
// binding. It is used for evidence (presence) and to check what this
// process writes; a guard is held whether or not it decodes.
func decodeMonitoringGuard(data []byte, b reportOutboxBinding) (monitoringGuardRecord, error) {
	fail := func(code string) (monitoringGuardRecord, error) {
		return monitoringGuardRecord{}, errors.New("monitoring guard: " + code)
	}
	if len(data) > monitoringGuardMax {
		return fail("size")
	}
	m, ok := mwDecode(data, monitoringGuardDepth)
	if !ok || !mwClosed(m, mwGuardMembers) {
		return fail("members")
	}
	if !bytes.Equal(mwCanonical(m), data) {
		return fail("not_canonical")
	}
	if f, ok := mwInt(m["format"]); !ok || f != monitoringGuardFormat {
		return fail("format")
	}
	var r monitoringGuardRecord
	dev, ok1 := mwString(m["device_id"], uuidAny)
	reg, ok2 := mwString(m["registration_id"], uuidAny)
	if !ok1 || !ok2 {
		return fail("binding")
	}
	if dev != b.DeviceID || reg != b.RegistrationID {
		return fail("foreign")
	}
	r.Binding = reportOutboxBinding{dev, reg}
	r.Op, _ = m["op"].(string)
	if !hmContains(mwGuardOps, r.Op) {
		return fail("op")
	}
	if monitoringGuardNeedsHead(r.Op) {
		var ok1, ok2 bool
		r.ReportID, ok1 = mwString(m["report_id"], uuidV4)
		r.ReportSeq, ok2 = mwInt(m["report_seq"])
		if !ok1 || !ok2 || r.ReportSeq < 1 {
			return fail("report")
		}
	} else if m["report_id"] != nil || m["report_seq"] != nil {
		return fail("report")
	}
	var ok3, ok4, ok5 bool
	r.Nonce, ok3 = mwString(m["nonce"], mwGuardNonce)
	r.AtMs, ok4 = mwParseTime(m["at"])
	r.PID, ok5 = mwInt(m["pid"])
	if !ok3 || !ok4 || !ok5 || r.PID < 1 {
		return fail("record")
	}
	return r, nil
}

// monitoringGuardPresence is the read-only classification of the guard
// name. Present is true for EVERY existing entry, whatever it is: a guard of
// this or another binding, a corrupt, oversized, unsafe, non-regular or
// multi-link entry, a symbolic link, or an entry that cannot be examined.
// Record is the decoded guard only when the entry is a safe single-link
// regular file of this binding (evidence; it changes nothing about Present).
type monitoringGuardPresence struct {
	Present bool
	Record  *monitoringGuardRecord
}

// inspectMonitoringGuard classifies the guard name of d without writing,
// following a link or changing anything. Only a certain absence (ENOENT) is
// absent; any other stat error counts as present (fail closed).
func inspectMonitoringGuard(d *managedDir, b reportOutboxBinding) monitoringGuardPresence {
	if !monitoringEntryPresent(d, monitoringGuardName) {
		return monitoringGuardPresence{}
	}
	p := monitoringGuardPresence{Present: true}
	f, err := d.open(monitoringGuardName, syscall.O_RDONLY, 0)
	if err != nil {
		return p
	}
	defer f.Close()
	var info syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &info) != nil || info.Mode&0077 != 0 {
		return p
	}
	data, err := io.ReadAll(io.LimitReader(f, monitoringGuardMax+1))
	if err != nil {
		return p
	}
	if r, err := decodeMonitoringGuard(data, b); err == nil {
		p.Record = &r
	}
	return p
}

// monitoringEntryPresent reports whether any entry exists under name in d.
// Only a certain absence (ENOENT) is absent; any other error counts as
// present (fail closed). O_PATH|O_NOFOLLOW names the entry itself (also a
// symbolic link or a FIFO) without following, reading or opening it for I/O.
func monitoringEntryPresent(d *managedDir, name string) bool {
	fd, err := syscall.Openat(int(d.f.Fd()), name, _O_PATH|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return false
	}
	if err == nil {
		syscall.Close(fd)
	}
	return true
}

// _O_PATH is Linux O_PATH (0x200000 on amd64 and arm64); package syscall
// does not define it.
const _O_PATH = 0x200000

type monitoringGuardState int

const (
	monitoringGuardIdle        monitoringGuardState = iota // no guard of this handle exists
	monitoringGuardEstablished                             // this handle's guard is durable
	monitoringGuardHeldState                               // sticky: no further protected step
)

// monitoringGuard is one process's guard handle for one binding and
// directory. It holds at most one guard (one cycle) at a time.
type monitoringGuard struct {
	mu      sync.Mutex
	dir     *managedDir
	binding reportOutboxBinding
	state   monitoringGuardState
	held    error // set with state held; never cleared
	data    []byte
	ident   fileIdent

	// Test-only hooks; always nil in the program. fault is called at the
	// named points and may return an error or end the process.
	fault func(point string) error
	now   func() time.Time
}

// newMonitoringGuard returns an idle handle. Nothing is read or written.
func newMonitoringGuard(d *managedDir, b reportOutboxBinding) (*monitoringGuard, error) {
	if d == nil || d.f == nil {
		return nil, errors.New("monitoring guard: no directory")
	}
	if err := checkReportBinding(b); err != nil {
		return nil, err
	}
	return &monitoringGuard{dir: d, binding: b}, nil
}

func (g *monitoringGuard) hook(point string) error {
	if g.fault != nil {
		return g.fault(point)
	}
	return nil
}

// hold makes the handle held for good with reason and returns the error.
func (g *monitoringGuard) hold(reason string, cause error) error {
	g.state = monitoringGuardHeldState
	g.data, g.ident = nil, fileIdent{}
	if cause != nil {
		g.held = fmt.Errorf("%w: %s: %w", errMonitoringGuardHeld, reason, cause)
	} else {
		g.held = fmt.Errorf("%w: %s", errMonitoringGuardHeld, reason)
	}
	return g.held
}

// Held returns the sticky held error, or nil while the handle is not held.
func (g *monitoringGuard) Held() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.held
}

// Establish publishes this handle's guard for op. head names the report for
// the send and continue operations and must be nil otherwise.
//
// nil means the guard is certainly visible and durable (temporary file
// written and synced, linked under the guard name, temporary name removed,
// directory synced): the caller may now run the protected steps. Any error
// means NO protected step may run:
//   - errMonitoringGuardNotEstablished: the failure was before linkat (the
//     temporary file is removed); nothing was published and the handle stays
//     idle, so a later cycle may try again;
//   - errMonitoringGuardHeld: an entry already existed under the name
//     (guard_present; it is never replaced, followed or examined), or linkat
//     failed otherwise, or removing the temporary name or syncing the
//     directory failed (guard_establish_uncertain). The handle is held for
//     good and whatever is on disk stays as it is;
//   - errMonitoringGuardUsage: invalid op/head or a handle that already
//     holds a guard; nothing was read or written.
func (g *monitoringGuard) Establish(op string, head *reportSentHead) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch g.state {
	case monitoringGuardHeldState:
		return g.held
	case monitoringGuardEstablished:
		return fmt.Errorf("%w: a guard is already established", errMonitoringGuardUsage)
	}
	rec, err := g.record(op, head)
	if err != nil {
		return err
	}
	data, err := encodeMonitoringGuard(rec)
	if err != nil {
		return fmt.Errorf("%w: %v", errMonitoringGuardUsage, err)
	}
	fd := int(g.dir.f.Fd())
	tmp, ident, err := g.writeTemp(data)
	if err != nil {
		return fmt.Errorf("%w: %w", errMonitoringGuardNotEstablished, err)
	}
	if err = g.hook("link"); err == nil {
		err = linkat(fd, tmp, fd, monitoringGuardName)
	}
	if err != nil {
		// linkat never replaces: EEXIST leaves the existing entry untouched.
		syscall.Unlinkat(fd, tmp)
		if errors.Is(err, syscall.EEXIST) {
			return g.hold(monitoringGuardHeldPresent, err)
		}
		return g.hold(monitoringGuardHeldUncertain, err)
	}
	// From here the guard may be visible (two links until the temporary
	// name is removed): every error holds and nothing is undone.
	if err = g.hook("unlink"); err == nil {
		err = syscall.Unlinkat(fd, tmp)
	}
	if err == nil {
		if err = g.hook("dirsync"); err == nil {
			err = g.dir.f.Sync()
		}
	}
	if err != nil {
		return g.hold(monitoringGuardHeldUncertain, err)
	}
	g.state, g.data, g.ident = monitoringGuardEstablished, data, ident
	return nil
}

func (g *monitoringGuard) record(op string, head *reportSentHead) (monitoringGuardRecord, error) {
	usage := func(msg string) (monitoringGuardRecord, error) {
		return monitoringGuardRecord{}, fmt.Errorf("%w: %s", errMonitoringGuardUsage, msg)
	}
	if !hmContains(mwGuardOps, op) {
		return usage("unknown op")
	}
	rec := monitoringGuardRecord{Binding: g.binding, Op: op, PID: int64(os.Getpid())}
	if monitoringGuardNeedsHead(op) {
		if head == nil || head.check() != nil {
			return usage("op needs a valid report")
		}
		if head.DeviceID != g.binding.DeviceID || head.RegistrationID != g.binding.RegistrationID {
			return usage("report of another binding")
		}
		rec.ReportID, rec.ReportSeq = head.ReportID, head.ReportSeq
	} else if head != nil {
		return usage("op takes no report")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return usage("nonce: " + err.Error())
	}
	rec.Nonce = hex.EncodeToString(nonce[:])
	now := time.Now
	if g.now != nil {
		now = g.now
	}
	rec.AtMs = now().UnixMilli()
	return rec, nil
}

// writeTemp writes data to a new private temporary file of the directory
// (create-new, never following a link), syncs and closes it, and returns
// its name and identity. On error the temporary file is removed.
func (g *monitoringGuard) writeTemp(data []byte) (string, fileIdent, error) {
	tmp := randomName()
	f, err := g.dir.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return "", fileIdent{}, err
	}
	fail := func(err error) (string, fileIdent, error) {
		f.Close()
		syscall.Unlinkat(int(g.dir.f.Fd()), tmp)
		return "", fileIdent{}, err
	}
	_, ident, err := statIdent(f)
	if err != nil {
		return fail(err)
	}
	if err = g.hook("write"); err != nil {
		return fail(err)
	}
	if _, err = f.Write(data); err != nil {
		return fail(err)
	}
	if err = g.hook("sync"); err != nil {
		return fail(err)
	}
	if err = f.Sync(); err != nil {
		return fail(err)
	}
	if err = f.Close(); err != nil {
		syscall.Unlinkat(int(g.dir.f.Fd()), tmp)
		return "", fileIdent{}, err
	}
	return tmp, ident, nil
}

// adoptMonitoringActivationGuard returns a handle that owns the existing
// guard entry of d, for the explicit offline activation resume only
// (F12-S4H2C, contract §3.2; the sole cross-process adoption). The entry
// must be a private regular file of the directory owner with one link that
// decodes as an op=activate guard of binding b; its file and the directory
// are synced before the handle is returned. Any other entry (another op,
// another binding, unreadable, unsafe, multi-link, absent) is refused with
// nothing written. The returned handle may Clear exactly the adopted bytes
// and inode, or Retain them, like a guard it established itself.
func adoptMonitoringActivationGuard(d *managedDir, b reportOutboxBinding) (*monitoringGuard, error) {
	g, err := newMonitoringGuard(d, b)
	if err != nil {
		return nil, err
	}
	refuse := func(cause error) (*monitoringGuard, error) {
		return nil, fmt.Errorf("monitoring guard: cannot adopt: %w", cause)
	}
	f, err := d.open(monitoringGuardName, syscall.O_RDONLY, 0)
	if err != nil {
		return refuse(err)
	}
	defer f.Close()
	st, ident, err := statIdent(f)
	if err != nil {
		return refuse(err)
	}
	if st.Mode&0077 != 0 || st.Nlink != 1 {
		return refuse(errors.New("unsafe guard file"))
	}
	data, err := io.ReadAll(io.LimitReader(f, monitoringGuardMax+1))
	if err != nil {
		return refuse(err)
	}
	r, err := decodeMonitoringGuard(data, b)
	if err != nil {
		return refuse(err)
	}
	if r.Op != monitoringGuardOpActivate {
		return refuse(fmt.Errorf("guard op %s", r.Op))
	}
	if err = f.Sync(); err != nil {
		return refuse(err)
	}
	if err = d.f.Sync(); err != nil {
		return refuse(err)
	}
	g.state, g.data, g.ident = monitoringGuardEstablished, data, ident
	return g, nil
}

// Clear removes this handle's guard of the current cycle.
//
// Caller obligation: call Clear ONLY when every protected step of the cycle
// returned a certain outcome (committed, or failed before its rename with
// the state unchanged) and no received Center answer is left unapplied.
// Otherwise call Retain. Clear cannot check this; it relies on it. A clear
// whose unlink took effect but whose directory sync failed (or was lost by
// a power failure) may leave the guard absent after a restart; that is safe
// only because every protected commit of the cycle had already returned
// success, so nothing uncertain is resumed.
//
// The entry under the guard name must be a safe private regular file with
// one link, the same device and inode, and exactly the bytes this handle
// wrote; then it is unlinked and the directory synced. Any error, including
// a substituted, foreign, modified or multi-link entry (which is never
// removed), makes the handle held for good (guard_clear_failed). On success
// the handle is idle again and a later cycle may establish a new guard.
func (g *monitoringGuard) Clear() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch g.state {
	case monitoringGuardHeldState:
		return g.held
	case monitoringGuardIdle:
		return fmt.Errorf("%w: no guard established", errMonitoringGuardUsage)
	}
	if err := g.verifyOwn(); err != nil {
		return g.hold(monitoringGuardHeldClear, err)
	}
	fd := int(g.dir.f.Fd())
	err := g.hook("clear_unlink")
	if err == nil {
		err = syscall.Unlinkat(fd, monitoringGuardName)
	}
	if err == nil {
		if err = g.hook("clear_dirsync"); err == nil {
			err = g.dir.f.Sync()
		}
	}
	if err != nil {
		return g.hold(monitoringGuardHeldClear, err)
	}
	g.state, g.data, g.ident = monitoringGuardIdle, nil, fileIdent{}
	return nil
}

func (g *monitoringGuard) verifyOwn() error {
	if err := g.hook("clear_open"); err != nil {
		return err
	}
	f, err := g.dir.open(monitoringGuardName, syscall.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, ident, err := statIdent(f)
	if err != nil {
		return err
	}
	if st.Mode&0077 != 0 || st.Nlink != 1 {
		return errors.New("monitoring guard: unsafe guard file")
	}
	if ident != g.ident {
		return errors.New("monitoring guard: guard file replaced")
	}
	data, err := io.ReadAll(io.LimitReader(f, monitoringGuardMax+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(data, g.data) {
		return errors.New("monitoring guard: guard content changed")
	}
	return nil
}

// Retain keeps this handle's established guard on disk and makes the handle
// held for good (guard_retained). The caller uses it when any protected
// step of the cycle was uncertain or an answer was left unapplied. Nothing
// is read or written.
func (g *monitoringGuard) Retain() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch g.state {
	case monitoringGuardHeldState:
		return g.held
	case monitoringGuardIdle:
		return fmt.Errorf("%w: no guard established", errMonitoringGuardUsage)
	}
	return g.hold(monitoringGuardHeldRetained, nil)
}

// Protect runs one protected cycle: Establish(op, head); only if that
// returned nil, steps runs once; if steps reports certain completion (see
// Clear for the obligation) the guard is cleared, otherwise it is retained.
// It returns the Establish error (steps not run), the Clear error, or the
// held error of Retain. steps must not use g.
func (g *monitoringGuard) Protect(op string, head *reportSentHead, steps func() (certain bool)) error {
	if err := g.Establish(op, head); err != nil {
		return err
	}
	if !steps() {
		return g.Retain()
	}
	return g.Clear()
}
