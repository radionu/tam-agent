//go:build linux

package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// Monitoring config-state store (F12-S4E2G): opens an EXISTING config-state
// file of a caller-supplied, already verified directory and durably commits
// reducer transitions to it (.AI-process/plans/F12-S4E2F-store-design.md R1).
//
// Open never creates, initializes, resets, repairs, archives or removes
// state: absent, unsafe, corrupt, non-canonical, oversize and foreign files
// are refused without writing. Since F12-S4H2C the only creation path is
// createMonitoringConfigStore (zero state, create-new), called by the
// explicit offline monitoring activation alone.
//
// Every success means only that the listed syscalls returned success to this
// process. Durability across power loss follows only if the filesystem honors
// rename atomicity and reports every persistence failure (healthy-filesystem
// assumption); the store cannot detect afterwards that this did not hold. It
// persists no uncertainty marker: a later open cannot tell that an earlier
// commit was uncertain, and a reopen proves nothing about durability.

var (
	errConfigStoreMissing       = errors.New("monitoring config store: missing")
	errConfigStoreExists        = errors.New("monitoring config store: already exists")
	errConfigStoreInvalid       = errors.New("monitoring config store: invalid state")
	errConfigStoreUnsafe        = errors.New("monitoring config store: unsafe entry")
	errConfigStoreStale         = errors.New("monitoring config store: file replaced outside this handle")
	errConfigStoreUncertain     = errors.New("monitoring config store: commit outcome uncertain")
	errConfigStoreInvalidHandle = errors.New("monitoring config store: handle invalid")
)

// Operational failures (an openat, fstat, read or fsync error other than the
// classified ones, a closed directory descriptor) are returned as plain
// wrapped errors. They judge nothing about the file's content and a later
// open may succeed; they do not show that the filesystem is healthy.

// fileIdent identifies the file that holds a handle's bytes.
type fileIdent struct {
	dev, ino uint64
}

// monitoringConfigStore is an open, exclusively locked config-state file.
// Lock order: the storage lock is taken once by open before the handle
// exists; every operation then takes mu. The storage lock is held until
// Close.
type monitoringConfigStore struct {
	mu      sync.Mutex
	dir     *managedDir
	name    string
	lock    io.Closer
	st      monitoringConfigState // == decode(data): the last state this handle established
	data    []byte                // exact canonical bytes of st
	ident   fileIdent             // file that held data when this handle last read or wrote it
	invalid error                 // set once (uncertain, stale or defect); never cleared
	closed  bool

	// Test-only hook; always nil in the program. Called at the named points
	// and may return an error or end the process.
	fault func(point string) error
}

func checkConfigStoreName(name string) error {
	// Same rules as the report outbox (shared regexp and reserved names).
	if !reportStateName.MatchString(name) || !safeName(name) || hmContains(reportStateReserved, name) {
		return errors.New("monitoring config store: unsafe or reserved name")
	}
	return nil
}

func statIdent(f *os.File) (syscall.Stat_t, fileIdent, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return st, fileIdent{}, err
	}
	return st, fileIdent{dev: uint64(st.Dev), ino: st.Ino}, nil
}

// readConfigStoreBounded reads at most monitoringConfigStateMax+1 bytes.
func readConfigStoreBounded(f *os.File) ([]byte, error) {
	return io.ReadAll(io.LimitReader(f, monitoringConfigStateMax+1))
}

// openConfigStateFile opens name read-only through the managedDir checks and the
// private-mode check, and classifies refusals: absent is errConfigStoreMissing;
// a symbolic link, a post-open refusal (not a regular file, other owner, more
// than one link, setuid/setgid/sticky, group/other write) or any group/other
// permission is errConfigStoreUnsafe; any other error is operational. An
// fstat failure inside managedDir.open is reported as unsafe (fail closed).
func openConfigStateFile(d *managedDir, name string) (*os.File, fileIdent, error) {
	f, err := d.open(name, syscall.O_RDONLY, 0)
	if err != nil {
		var errno syscall.Errno
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, fileIdent{}, errConfigStoreMissing
		case errors.Is(err, syscall.ELOOP), !errors.As(err, &errno):
			return nil, fileIdent{}, fmt.Errorf("%w: %w", errConfigStoreUnsafe, err)
		}
		return nil, fileIdent{}, fmt.Errorf("monitoring config store: open: %w", err)
	}
	st, id, err := statIdent(f)
	if err != nil {
		f.Close()
		return nil, fileIdent{}, fmt.Errorf("monitoring config store: stat: %w", err)
	}
	if st.Mode&0077 != 0 {
		f.Close()
		return nil, fileIdent{}, fmt.Errorf("%w: file not private", errConfigStoreUnsafe)
	}
	return f, id, nil
}

// openMonitoringConfigStore opens EXISTING state bound to b; it never
// creates, initializes, resets or repairs it. Apart from the lock file
// name+".lock" (created if absent; it is not state) nothing is written.
func openMonitoringConfigStore(d *managedDir, name string, b monitoringConfigBinding) (*monitoringConfigStore, error) {
	return openMonitoringConfigStoreHooked(d, name, b, nil)
}

func openMonitoringConfigStoreHooked(d *managedDir, name string, b monitoringConfigBinding, fault func(string) error) (*monitoringConfigStore, error) {
	if d == nil || d.f == nil {
		return nil, errors.New("monitoring config store: no directory")
	}
	if err := checkConfigStoreName(name); err != nil {
		return nil, err
	}
	if _, err := zeroMonitoringConfigState(b); err != nil {
		return nil, fmt.Errorf("monitoring config store: %w", err)
	}
	// The directory must be private: managedDir does not record whether it
	// was opened as private.
	var ds syscall.Stat_t
	if err := syscall.Fstat(int(d.f.Fd()), &ds); err != nil {
		return nil, fmt.Errorf("monitoring config store: directory: %w", err)
	}
	if ds.Mode&syscall.S_IFMT != syscall.S_IFDIR || ds.Uid != d.uid || ds.Mode&0077 != 0 {
		return nil, fmt.Errorf("%w: directory not a private directory of the owner", errConfigStoreUnsafe)
	}
	l, err := d.lock(name + ".lock")
	if err != nil {
		return nil, fmt.Errorf("monitoring config store: lock: %w", err)
	}
	s := &monitoringConfigStore{dir: d, name: name, lock: l, fault: fault}
	if err = s.load(b); err != nil {
		l.Close()
		return nil, err
	}
	return s, nil
}

// createMonitoringConfigStore creates new zero state (no high, no last_good,
// no refusal) bound to b under name and returns it open (F12-S4H2C). It
// mirrors createReportOutbox: the file is written as a private temporary
// file, synced and published with linkat, which never replaces an existing
// entry (also a symbolic link, a corrupt or foreign file). Its only caller is
// the explicit offline monitoring activation; it is not evidence that the
// registration never had config state before.
//
// An existing entry is errConfigStoreExists and nothing is changed. A failure
// before linkat publishes nothing. From linkat on, any error is
// errConfigStoreUncertain and no handle is returned: the name may be visible,
// with two links until the temporary name is removed (open refuses that).
func createMonitoringConfigStore(d *managedDir, name string, b monitoringConfigBinding) (*monitoringConfigStore, error) {
	return createMonitoringConfigStoreHooked(d, name, b, nil)
}

func createMonitoringConfigStoreHooked(d *managedDir, name string, b monitoringConfigBinding, fault func(string) error) (*monitoringConfigStore, error) {
	if d == nil || d.f == nil {
		return nil, errors.New("monitoring config store: no directory")
	}
	if err := checkConfigStoreName(name); err != nil {
		return nil, err
	}
	st, err := zeroMonitoringConfigState(b)
	if err != nil {
		return nil, fmt.Errorf("monitoring config store: %w", err)
	}
	data, err := encodeMonitoringConfigState(st)
	if err != nil {
		return nil, fmt.Errorf("monitoring config store: %w", err)
	}
	var ds syscall.Stat_t
	if err := syscall.Fstat(int(d.f.Fd()), &ds); err != nil {
		return nil, fmt.Errorf("monitoring config store: directory: %w", err)
	}
	if ds.Mode&syscall.S_IFMT != syscall.S_IFDIR || ds.Uid != d.uid || ds.Mode&0077 != 0 {
		return nil, fmt.Errorf("%w: directory not a private directory of the owner", errConfigStoreUnsafe)
	}
	l, err := d.lock(name + ".lock")
	if err != nil {
		return nil, fmt.Errorf("monitoring config store: lock: %w", err)
	}
	s := &monitoringConfigStore{dir: d, name: name, lock: l, fault: fault}
	tmp, id, err := s.writeTemp(data)
	if err != nil {
		l.Close()
		return nil, err
	}
	fd := int(d.f.Fd())
	if err = s.hook("link"); err == nil {
		err = linkat(fd, tmp, fd, name)
	}
	if err != nil {
		syscall.Unlinkat(fd, tmp)
		l.Close()
		if errors.Is(err, syscall.EEXIST) {
			return nil, errConfigStoreExists
		}
		// A failed link publishes nothing; still refuse to guess.
		return nil, fmt.Errorf("%w: %w", errConfigStoreUncertain, err)
	}
	if err = s.hook("unlink"); err == nil {
		err = syscall.Unlinkat(fd, tmp)
	}
	if err == nil {
		if err = s.hook("dirsync"); err == nil {
			err = d.f.Sync()
		}
	}
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("%w: %w", errConfigStoreUncertain, err)
	}
	s.st, s.data, s.ident = st, data, id
	return s, nil
}

// load reads, syncs and decodes the state file. The file and directory are
// synced before decoding, so a rename left visible by a process that died
// before its directory sync is made durable (under the healthy-filesystem
// assumption) before anything acts on it.
func (s *monitoringConfigStore) load(b monitoringConfigBinding) error {
	f, id, err := openConfigStateFile(s.dir, s.name)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := readConfigStoreBounded(f)
	if err != nil {
		return fmt.Errorf("monitoring config store: read: %w", err)
	}
	if len(data) > monitoringConfigStateMax {
		return fmt.Errorf("%w: monitoring config state: size", errConfigStoreInvalid)
	}
	if err = s.hook("filesync"); err == nil {
		err = f.Sync()
	}
	if err == nil {
		if err = s.hook("opendirsync"); err == nil {
			err = s.dir.f.Sync()
		}
	}
	if err != nil {
		return fmt.Errorf("monitoring config store: sync: %w", err)
	}
	st, err := decodeMonitoringConfigState(data, b)
	if err != nil {
		return fmt.Errorf("%w: %w", errConfigStoreInvalid, err)
	}
	s.st, s.data, s.ident = st, data, id
	return nil
}

func (s *monitoringConfigStore) hook(point string) error {
	if s.fault != nil {
		return s.fault(point)
	}
	return nil
}

func (s *monitoringConfigStore) usable() error {
	if s.closed {
		return errors.New("monitoring config store: closed")
	}
	if s.invalid != nil {
		return fmt.Errorf("%w: %w", errConfigStoreInvalidHandle, s.invalid)
	}
	return nil
}

// invalidate makes the handle refuse everything but Close from now on.
func (s *monitoringConfigStore) invalidate(err error) error {
	s.invalid = err
	return err
}

// Snapshot returns a copy of the last state this handle established (open or
// successful commit). It performs no I/O and is not a fresh read of the disk.
func (s *monitoringConfigStore) Snapshot() (monitoringConfigState, error) {
	if s == nil {
		return monitoringConfigState{}, errors.New("monitoring config store: nil handle")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return monitoringConfigState{}, err
	}
	return s.st.clone(), nil
}

// Apply reduces one fetch outcome on the handle's state and, if the state
// changed, commits it. The effect is returned only after the commit's
// syscalls succeeded, or when nothing changed: then nothing is read or
// written at all, and the effect is computed from the handle's memory only
// (a file replaced outside the handle is not noticed).
//
// A caller fault (reducer error, closed or invalid handle) does no I/O and
// leaves the handle as it was. A failure before the rename leaves the state
// file untouched by this handle and the handle usable. A stale file, a
// defect, or any failure from the rename on makes the handle invalid; after
// errConfigStoreUncertain nothing is claimed about which version is visible
// or durable, nothing is adopted, restored or retried, and the temporary file
// (if any) is kept.
func (s *monitoringConfigStore) Apply(in monitoringFetchOutcome, caps *monitoringCapabilities, now time.Time) (monitoringConfigEffect, error) {
	if s == nil {
		return monitoringConfigEffect{}, errors.New("monitoring config store: nil handle")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return monitoringConfigEffect{}, err
	}
	next, eff, err := reduceMonitoringConfig(s.st, in, caps, now)
	if err != nil {
		return monitoringConfigEffect{}, err
	}
	if !eff.Changed {
		if !sameMonitoringConfigState(next, s.st) {
			return monitoringConfigEffect{}, s.invalidate(errors.New("monitoring config store: defect: unchanged effect with a different state"))
		}
		return eff, nil
	}
	data, err := encodeMonitoringConfigState(next)
	if err != nil {
		return monitoringConfigEffect{}, s.invalidate(fmt.Errorf("monitoring config store: defect: %w", err))
	}
	if bytes.Equal(data, s.data) {
		return monitoringConfigEffect{}, s.invalidate(errors.New("monitoring config store: defect: changed effect with identical bytes"))
	}
	if err = s.checkCurrent(); err != nil {
		return monitoringConfigEffect{}, err
	}
	tmp, id, err := s.writeTemp(data)
	if err != nil {
		return monitoringConfigEffect{}, err
	}
	fd := int(s.dir.f.Fd())
	if err = s.hook("prerename"); err != nil {
		syscall.Unlinkat(fd, tmp)
		return monitoringConfigEffect{}, err
	}
	if err = syscall.Renameat(fd, tmp, fd, s.name); err != nil {
		return monitoringConfigEffect{}, s.uncertain(err)
	}
	if err = s.hook("dirsync"); err == nil {
		err = s.dir.f.Sync()
	}
	if err != nil {
		return monitoringConfigEffect{}, s.uncertain(err)
	}
	s.st, s.data, s.ident = next, data, id
	return eff, nil
}

func (s *monitoringConfigStore) uncertain(err error) error {
	return s.invalidate(fmt.Errorf("%w: %w", errConfigStoreUncertain, err))
}

// checkCurrent is the stale-writer guard: the state file must still be the
// file and bytes this handle last read or wrote. Missing, unsafe, replaced or
// different makes the handle invalid (errConfigStoreStale); an operational
// error leaves it valid. It checks the state file only and is not atomic
// with the following rename: it detects only changes already visible here.
func (s *monitoringConfigStore) checkCurrent() error {
	f, id, err := openConfigStateFile(s.dir, s.name)
	if err != nil {
		if errors.Is(err, errConfigStoreMissing) || errors.Is(err, errConfigStoreUnsafe) {
			return s.invalidate(fmt.Errorf("%w: %w", errConfigStoreStale, err))
		}
		return err
	}
	defer f.Close()
	if id != s.ident {
		return s.invalidate(fmt.Errorf("%w: other file", errConfigStoreStale))
	}
	data, err := readConfigStoreBounded(f)
	if err != nil {
		return fmt.Errorf("monitoring config store: read: %w", err)
	}
	if !bytes.Equal(data, s.data) {
		return s.invalidate(fmt.Errorf("%w: other content", errConfigStoreStale))
	}
	return nil
}

// writeTemp writes data to a new private temporary file of the directory,
// syncs and closes it, and returns its name and identity. On error the
// temporary file is removed.
func (s *monitoringConfigStore) writeTemp(data []byte) (string, fileIdent, error) {
	tmp := randomName()
	fd := int(s.dir.f.Fd())
	f, err := s.dir.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return "", fileIdent{}, err
	}
	fail := func(err error) (string, fileIdent, error) {
		f.Close()
		syscall.Unlinkat(fd, tmp)
		return "", fileIdent{}, err
	}
	_, id, err := statIdent(f)
	if err != nil {
		return fail(err)
	}
	if err = s.hook("write"); err != nil {
		return fail(err)
	}
	// os.File.Write reports a short write as an error.
	if _, err = f.Write(data); err != nil {
		return fail(err)
	}
	if err = s.hook("sync"); err != nil {
		return fail(err)
	}
	if err = f.Sync(); err != nil {
		return fail(err)
	}
	if err = f.Close(); err != nil {
		syscall.Unlinkat(fd, tmp)
		return "", fileIdent{}, err
	}
	return tmp, id, nil
}

// Close releases the storage lock; every method refuses afterwards. It is
// idempotent and the only operation an invalid handle accepts.
func (s *monitoringConfigStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.lock.Close()
}
