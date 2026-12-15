//go:build linux

package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"syscall"
	"time"
)

// Explicit offline monitoring activation and read-only startup
// classification (F12-S4H2C, contract F12-S4H2 §2-§3, Slice 3).
//
// Activation is the only path that creates monitoring state. It runs offline
// under the instance's control.lock (the supervisor holds that lock for its
// lifetime) on an already verified private control directory and needs an
// explicit first-activation assertion: the absence of local files proves
// nothing. Inside an op=activate write-ahead guard it creates the marker
// (phase activating), zero config state, empty report state, replaces the
// marker with phase active and only then clears the guard. Any error after
// the guard is established keeps the guard.
//
// An interrupted activation is resumed only by re-running the same explicit
// command with positive provenance (a valid same-binding activating marker
// or op=activate guard) and only if every present entry is safe and every
// present data file is exactly zero state. Nothing here recreates lost
// state, resets, releases a guard or recovers (Gate R).
//
// classifyMonitoring is the read-only startup classification the supervisor
// will use in the next slice. It creates no file (also no lock file) and
// changes no content; it only syncs the files it trusts. No supervisor loop,
// network path or IPC operation calls anything here yet.

const (
	monitoringConfigName = "monitoring-config.json"
	monitoringReportName = "monitoring-report.json"

	monitoringActivationFormat = 1
	monitoringActivationMax    = 2048 // bytes of the marker file
	monitoringActivationDepth  = 1

	monitoringPhaseActivating = "activating"
	monitoringPhaseActive     = "active"
	monitoringAssertionFirst  = "first_activation"
	monitoringVersionUnknown  = "unversioned"

	// Startup classification states (contract §3.3).
	monitoringStateHeld         = "held"
	monitoringStateRecovery     = "recovery_required"
	monitoringStateNotActivated = "not_activated"
	monitoringStateIncomplete   = "activation_incomplete"
	monitoringStateActive       = "active"
	monitoringReasonGuard       = monitoringGuardHeldPresent
	monitoringReasonUnreadable  = "activation_record_unreadable"
	monitoringReasonMissing     = "activation_record_missing"
	monitoringEntryClassMissing = "missing"
	monitoringEntryClassUnsafe  = "unsafe"
	monitoringEntryClassUnread  = "unreadable"
	monitoringEntryClassInvalid = "invalid"
	monitoringEntryClassNotZero = "not_zero"
	monitoringFileClassConfig   = "config"
	monitoringFileClassReport   = "report"
	monitoringActivateLockName  = "control.lock"
)

var (
	// errMonitoringActivationRefused: activation refused before any write.
	errMonitoringActivationRefused = errors.New("monitoring activation: refused")
	// errMonitoringActivationFailed: a step after the guard was established
	// failed; the guard is kept and monitoring stays held (Gate R).
	errMonitoringActivationFailed = errors.New("monitoring activation: failed; guard kept")

	mwActivationMembers = []string{"asserted_at", "assertion", "config_name", "device_id", "format", "phase", "reason", "registration_id", "report_name", "supervisor_version"}
	mwActivationPhases  = []string{monitoringPhaseActivating, monitoringPhaseActive}
	mwActivationVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)
)

// monitoringActivationRecord is the content of the activation marker
// (closed canonical JSON format 1). AssertedAtMs, Reason and Version are an
// audit record and never used for a decision.
type monitoringActivationRecord struct {
	Binding      reportOutboxBinding
	Phase        string
	Reason       string
	AssertedAtMs int64
	Version      string
}

func checkMonitoringActivationReason(reason string) error {
	if checkReportRetryReason(reason) != nil {
		return errors.New("reason must be nonblank UTF-8 of at most 256 bytes without control characters")
	}
	return nil
}

func encodeMonitoringActivation(r monitoringActivationRecord) ([]byte, error) {
	at, ok := mwFormatTime(r.AssertedAtMs)
	if !ok {
		return nil, errors.New("monitoring activation: time out of range")
	}
	m := map[string]any{
		"asserted_at": at, "assertion": monitoringAssertionFirst, "config_name": monitoringConfigName,
		"device_id": r.Binding.DeviceID, "format": mwNumber(monitoringActivationFormat), "phase": r.Phase,
		"reason": r.Reason, "registration_id": r.Binding.RegistrationID, "report_name": monitoringReportName,
		"supervisor_version": r.Version,
	}
	if !mwValidUTF8(m) {
		return nil, errors.New("monitoring activation: invalid UTF-8")
	}
	data := mwCanonical(m)
	back, err := decodeMonitoringActivation(data, r.Binding)
	if err != nil {
		return nil, fmt.Errorf("monitoring activation: refusing to write invalid marker: %w", err)
	}
	if back != r {
		return nil, errors.New("monitoring activation: refusing to write a marker that does not read back equal")
	}
	return data, nil
}

// decodeMonitoringActivation applies the closed schema of the marker and its
// binding: exactly the listed members in canonical form, format 1, the fixed
// assertion and file names, a known phase, a valid reason and version.
func decodeMonitoringActivation(data []byte, b reportOutboxBinding) (monitoringActivationRecord, error) {
	fail := func(code string) (monitoringActivationRecord, error) {
		return monitoringActivationRecord{}, errors.New("monitoring activation: " + code)
	}
	if len(data) > monitoringActivationMax {
		return fail("size")
	}
	m, ok := mwDecode(data, monitoringActivationDepth)
	if !ok || !mwClosed(m, mwActivationMembers) {
		return fail("members")
	}
	if !bytes.Equal(mwCanonical(m), data) {
		return fail("not_canonical")
	}
	if f, ok := mwInt(m["format"]); !ok || f != monitoringActivationFormat {
		return fail("format")
	}
	dev, ok1 := mwString(m["device_id"], uuidAny)
	reg, ok2 := mwString(m["registration_id"], uuidAny)
	if !ok1 || !ok2 {
		return fail("binding")
	}
	if dev != b.DeviceID || reg != b.RegistrationID {
		return fail("foreign")
	}
	r := monitoringActivationRecord{Binding: reportOutboxBinding{dev, reg}}
	if s, _ := m["assertion"].(string); s != monitoringAssertionFirst {
		return fail("assertion")
	}
	if s, _ := m["config_name"].(string); s != monitoringConfigName {
		return fail("config_name")
	}
	if s, _ := m["report_name"].(string); s != monitoringReportName {
		return fail("report_name")
	}
	r.Phase, _ = m["phase"].(string)
	if !hmContains(mwActivationPhases, r.Phase) {
		return fail("phase")
	}
	r.Reason, _ = m["reason"].(string)
	if checkMonitoringActivationReason(r.Reason) != nil {
		return fail("reason")
	}
	if r.AssertedAtMs, ok = mwParseTime(m["asserted_at"]); !ok {
		return fail("asserted_at")
	}
	if r.Version, ok = mwString(m["supervisor_version"], mwActivationVersion); !ok {
		return fail("supervisor_version")
	}
	return r, nil
}

// monitoringEntryRead is one named entry of the control directory read for
// classification. Class is empty when Data holds the synced bytes of a safe
// single-link private regular file; otherwise it is missing (certain ENOENT),
// unsafe (symbolic link, not a regular file, other owner, more than one
// link, setuid/setgid/sticky or any group/other permission) or unreadable
// (any other error; fail closed).
type monitoringEntryRead struct {
	Data  []byte
	Class string
	Err   error
}

// readMonitoringEntry opens name read-only without following a link and
// without creating anything, reads at most max+1 bytes, then syncs the file
// and the directory so that what is trusted is durable (as the stores do
// before decoding). It never takes a lock.
func readMonitoringEntry(d *managedDir, name string, max int64) monitoringEntryRead {
	f, err := d.open(name, syscall.O_RDONLY, 0)
	if err != nil {
		var errno syscall.Errno
		switch {
		case errors.Is(err, syscall.ENOENT):
			return monitoringEntryRead{Class: monitoringEntryClassMissing, Err: err}
		case errors.Is(err, syscall.ELOOP), !errors.As(err, &errno):
			return monitoringEntryRead{Class: monitoringEntryClassUnsafe, Err: err}
		}
		return monitoringEntryRead{Class: monitoringEntryClassUnread, Err: err}
	}
	defer f.Close()
	st, _, err := statIdent(f)
	if err != nil {
		return monitoringEntryRead{Class: monitoringEntryClassUnread, Err: err}
	}
	if st.Mode&0077 != 0 {
		return monitoringEntryRead{Class: monitoringEntryClassUnsafe, Err: errors.New("file not private")}
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(data)) > max {
		return monitoringEntryRead{Class: monitoringEntryClassInvalid, Err: errors.New("file too large")}
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = d.f.Sync()
	}
	if err != nil {
		return monitoringEntryRead{Class: monitoringEntryClassUnread, Err: err}
	}
	return monitoringEntryRead{Data: data}
}

// readMonitoringMarker reads and decodes the marker. Class is set as for
// readMonitoringEntry, or invalid when the bytes are not a valid marker of b.
func readMonitoringMarker(d *managedDir, b reportOutboxBinding) (*monitoringActivationRecord, []byte, monitoringEntryRead) {
	e := readMonitoringEntry(d, monitoringActivationName, monitoringActivationMax)
	if e.Class != "" {
		return nil, nil, e
	}
	r, err := decodeMonitoringActivation(e.Data, b)
	if err != nil {
		return nil, nil, monitoringEntryRead{Class: monitoringEntryClassInvalid, Err: err}
	}
	return &r, e.Data, e
}

// readMonitoringConfigFile and readMonitoringReportFile classify one data
// file for its binding. zero reports whether it holds exactly zero state.
func readMonitoringConfigFile(d *managedDir, b reportOutboxBinding) (zero bool, e monitoringEntryRead) {
	e = readMonitoringEntry(d, monitoringConfigName, monitoringConfigStateMax)
	if e.Class != "" {
		return false, e
	}
	cb := monitoringConfigBinding(b)
	st, err := decodeMonitoringConfigState(e.Data, cb)
	if err != nil {
		return false, monitoringEntryRead{Class: monitoringEntryClassInvalid, Err: err}
	}
	z, err := zeroMonitoringConfigState(cb)
	return err == nil && sameMonitoringConfigState(st, z), e
}

func readMonitoringReportFile(d *managedDir, b reportOutboxBinding) (zero bool, e monitoringEntryRead) {
	e = readMonitoringEntry(d, monitoringReportName, reportStateMax)
	if e.Class != "" {
		return false, e
	}
	st, err := decodeReportState(e.Data, b)
	if err != nil {
		return false, monitoringEntryRead{Class: monitoringEntryClassInvalid, Err: err}
	}
	return st.ReportSeq == 0 && st.Pending == nil && st.LastACK == nil && st.Intervention == nil && st.Retry == nil, e
}

// monitoringClassification is the result of classifyMonitoring.
type monitoringClassification struct {
	State  string                      // held, recovery_required, not_activated, activation_incomplete, active
	Reason string                      // guard_present, activation_record_unreadable, activation_record_missing, or <file>:<class>
	Guard  *monitoringGuardRecord      // decoded guard when held and readable (evidence only)
	Marker *monitoringActivationRecord // decoded marker when readable
}

// classifyMonitoring is the read-only startup classification of the
// monitoring entries of d for binding b (contract §3.3), evaluated top-down;
// the first match wins:
//   - any entry under the guard name (readable or not, any type or link
//     count): held, guard_present;
//   - marker present but unsafe, unreadable, multi-link, corrupt or of
//     another binding: recovery_required, activation_record_unreadable;
//   - no marker, no config, no report: not_activated;
//   - no marker, any data entry present: recovery_required,
//     activation_record_missing;
//   - marker activating: activation_incomplete (operator resume only);
//   - marker active and a data file missing, unsafe, unreadable or invalid
//     (including another binding): recovery_required, <file>:<class>;
//   - marker active, both files valid for b: active.
//
// It never creates an entry (no lock file), writes, renames or removes
// anything, and never returns an error: every doubt classifies as a
// non-active state. The marker and data files are synced before trusted.
func classifyMonitoring(d *managedDir, b reportOutboxBinding) monitoringClassification {
	if g := inspectMonitoringGuard(d, b); g.Present {
		return monitoringClassification{State: monitoringStateHeld, Reason: monitoringReasonGuard, Guard: g.Record}
	}
	marker, _, me := readMonitoringMarker(d, b)
	switch {
	case me.Class == monitoringEntryClassMissing:
		if !monitoringEntryPresent(d, monitoringConfigName) && !monitoringEntryPresent(d, monitoringReportName) {
			return monitoringClassification{State: monitoringStateNotActivated}
		}
		return monitoringClassification{State: monitoringStateRecovery, Reason: monitoringReasonMissing}
	case me.Class != "":
		return monitoringClassification{State: monitoringStateRecovery, Reason: monitoringReasonUnreadable}
	case marker.Phase == monitoringPhaseActivating:
		return monitoringClassification{State: monitoringStateIncomplete, Marker: marker}
	}
	if _, e := readMonitoringConfigFile(d, b); e.Class != "" {
		return monitoringClassification{State: monitoringStateRecovery, Reason: monitoringFileClassConfig + ":" + e.Class, Marker: marker}
	}
	if _, e := readMonitoringReportFile(d, b); e.Class != "" {
		return monitoringClassification{State: monitoringStateRecovery, Reason: monitoringFileClassReport + ":" + e.Class, Marker: marker}
	}
	return monitoringClassification{State: monitoringStateActive, Marker: marker}
}

// ---------------------------------------------------------------------------
// Activation

// monitoringActivationRequest is the operator's explicit request.
type monitoringActivationRequest struct {
	RegistrationID string
	Assert         bool   // --assert-first-activation
	Reason         string // operator text, recorded in a new marker
	Audience       string // the instance configuration's audience
}

// monitoringActivationResult describes a completed activation.
type monitoringActivationResult struct {
	Resumed bool   // an interrupted activation was completed
	Marker  []byte // the final active marker bytes
}

// monitoringActivation is one run of the offline activation on d.
type monitoringActivation struct {
	dir *managedDir
	req monitoringActivationRequest

	// Test-only hooks; always nil in the program. fault is called at named
	// points (also inside the guard and both stores, prefixed guard:,
	// config: and report:) and may return an error or end the process.
	fault func(point string) error
	now   func() time.Time
}

func (a *monitoringActivation) hook(point string) error {
	if a.fault != nil {
		return a.fault(point)
	}
	return nil
}

func (a *monitoringActivation) sub(prefix string) func(string) error {
	if a.fault == nil {
		return nil
	}
	return func(point string) error { return a.fault(prefix + point) }
}

// activateMonitoring runs the explicit offline activation on d for req.
func activateMonitoring(d *managedDir, req monitoringActivationRequest) (monitoringActivationResult, error) {
	a := &monitoringActivation{dir: d, req: req}
	return a.run()
}

func refuseActivation(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errMonitoringActivationRefused, fmt.Sprintf(format, args...))
}

// checkRequest validates the request before anything is opened.
func (a *monitoringActivation) checkRequest() error {
	if a.dir == nil || a.dir.f == nil {
		return refuseActivation("no control directory")
	}
	if !a.req.Assert {
		return refuseActivation("--assert-first-activation is required: local absence of monitoring files proves nothing")
	}
	if !uuidAny.MatchString(a.req.RegistrationID) {
		return refuseActivation("invalid registration id")
	}
	if err := checkMonitoringActivationReason(a.req.Reason); err != nil {
		return refuseActivation("%v", err)
	}
	if a.req.Audience == "" {
		return refuseActivation("instance audience missing")
	}
	return nil
}

// enrolledBinding reads state.json with the broker's load rules and returns
// the enrolled binding, which must name the requested registration.
func (a *monitoringActivation) enrolledBinding() (reportOutboxBinding, error) {
	raw, err := a.dir.read("state.json", 16384)
	if err != nil {
		return reportOutboxBinding{}, refuseActivation("enrolled state prerequisite: %v", err)
	}
	var st clientState
	if err = closedJSON(raw, &st); err != nil {
		return reportOutboxBinding{}, refuseActivation("enrolled state: %v", err)
	}
	if err = validateState(&st); err != nil {
		return reportOutboxBinding{}, refuseActivation("enrolled state: %v", err)
	}
	if !enrolledStateAdmitted(&st, a.req.Audience) {
		return reportOutboxBinding{}, refuseActivation("enrolled identity/audience prerequisite")
	}
	if st.RegistrationID != a.req.RegistrationID {
		return reportOutboxBinding{}, refuseActivation("registration id does not match the enrolled registration")
	}
	b := reportOutboxBinding{DeviceID: st.DeviceID, RegistrationID: st.RegistrationID}
	if err = checkReportBinding(b); err != nil {
		return reportOutboxBinding{}, refuseActivation("enrolled binding: %v", err)
	}
	return b, nil
}

// activationPlan is the validated evidence found under control.lock.
type activationPlan struct {
	resume       bool
	adoptGuard   bool                        // a valid op=activate guard exists
	marker       *monitoringActivationRecord // valid activating marker, if present
	markerData   []byte
	configExists bool // present and verified zero
	reportExists bool // present and verified zero
}

// plan validates every monitoring entry before any mutation (contract §3.1
// step 2 and §3.2). Every refusal leaves the directory unchanged.
func (a *monitoringActivation) plan(b reportOutboxBinding) (activationPlan, error) {
	var p activationPlan
	d := a.dir
	marker, markerData, me := readMonitoringMarker(d, b)
	switch {
	case me.Class == monitoringEntryClassMissing:
	case me.Class != "":
		return p, refuseActivation("%s: marker %s: %v", monitoringReasonUnreadable, me.Class, me.Err)
	case marker.Phase == monitoringPhaseActive:
		return p, refuseActivation("monitoring is already active for this registration")
	default:
		p.marker, p.markerData = marker, markerData
	}
	if g := inspectMonitoringGuard(d, b); g.Present {
		if g.Record == nil || g.Record.Op != monitoringGuardOpActivate {
			op := "unreadable"
			if g.Record != nil {
				op = g.Record.Op
			}
			return p, refuseActivation("%s: guard (%s) is not an activation guard of this registration", monitoringReasonGuard, op)
		}
		p.adoptGuard = true
	}
	p.resume = p.marker != nil || p.adoptGuard
	configPresent := monitoringEntryPresent(d, monitoringConfigName)
	reportPresent := monitoringEntryPresent(d, monitoringReportName)
	if !p.resume {
		if configPresent || reportPresent {
			return p, refuseActivation("%s: monitoring files exist without activation provenance", monitoringReasonMissing)
		}
		return p, nil
	}
	// Resume: every present data file must be safe, single-link, of this
	// binding and exactly zero state; reads sync file and directory.
	if configPresent {
		zero, e := readMonitoringConfigFile(d, b)
		if e.Class != "" {
			return p, refuseActivation("%s:%s: %v", monitoringFileClassConfig, e.Class, e.Err)
		}
		if !zero {
			return p, refuseActivation("%s:%s", monitoringFileClassConfig, monitoringEntryClassNotZero)
		}
		p.configExists = true
	}
	if reportPresent {
		zero, e := readMonitoringReportFile(d, b)
		if e.Class != "" {
			return p, refuseActivation("%s:%s: %v", monitoringFileClassReport, e.Class, e.Err)
		}
		if !zero {
			return p, refuseActivation("%s:%s", monitoringFileClassReport, monitoringEntryClassNotZero)
		}
		p.reportExists = true
	}
	return p, nil
}

func (a *monitoringActivation) run() (monitoringActivationResult, error) {
	if err := a.checkRequest(); err != nil {
		return monitoringActivationResult{}, err
	}
	lock, err := a.dir.lock(monitoringActivateLockName)
	if err != nil {
		return monitoringActivationResult{}, refuseActivation("control lock (supervisor running or instance busy): %v", err)
	}
	defer lock.Close()
	b, err := a.enrolledBinding()
	if err != nil {
		return monitoringActivationResult{}, err
	}
	p, err := a.plan(b)
	if err != nil {
		return monitoringActivationResult{}, err
	}
	if err = a.hook("planned"); err != nil {
		return monitoringActivationResult{}, refuseActivation("%v", err)
	}

	// Guard: adopt the validated activation guard, or establish a new one.
	var g *monitoringGuard
	if p.adoptGuard {
		if g, err = adoptMonitoringActivationGuard(a.dir, b); err != nil {
			return monitoringActivationResult{}, refuseActivation("%v", err)
		}
		g.fault = a.sub("guard:")
	} else {
		if g, err = newMonitoringGuard(a.dir, b); err != nil {
			return monitoringActivationResult{}, refuseActivation("%v", err)
		}
		g.now, g.fault = a.now, a.sub("guard:")
		if err = g.Establish(monitoringGuardOpActivate, nil); err != nil {
			if errors.Is(err, errMonitoringGuardNotEstablished) {
				return monitoringActivationResult{}, refuseActivation("%v", err)
			}
			return monitoringActivationResult{}, fmt.Errorf("%w: %w", errMonitoringActivationFailed, err)
		}
	}
	final, err := a.protected(b, p)
	if err != nil {
		g.Retain()
		return monitoringActivationResult{}, fmt.Errorf("%w: %w", errMonitoringActivationFailed, err)
	}
	if err = g.Clear(); err != nil {
		return monitoringActivationResult{}, fmt.Errorf("%w: marker active but %w", errMonitoringActivationFailed, err)
	}
	return monitoringActivationResult{Resumed: p.resume, Marker: final}, nil
}

// protected runs steps 4-6 of contract §3.1 inside the guard, creating only
// absent entries: marker activating, config zero state, report state, then
// the marker replaced by phase active. It returns the active marker bytes.
func (a *monitoringActivation) protected(b reportOutboxBinding, p activationPlan) ([]byte, error) {
	if err := a.hook("after_guard"); err != nil {
		return nil, err
	}
	rec, data := p.marker, p.markerData
	if rec == nil {
		now := time.Now
		if a.now != nil {
			now = a.now
		}
		// The supervisor is stamped with its source commit only.
		version := monitoringVersionUnknown
		if commitPattern.MatchString(BootstrapBuildCommit) {
			version = BootstrapBuildCommit
		}
		r := monitoringActivationRecord{Binding: b, Phase: monitoringPhaseActivating, Reason: a.req.Reason, AssertedAtMs: now().UnixMilli(), Version: version}
		var err error
		if data, err = encodeMonitoringActivation(r); err != nil {
			return nil, err
		}
		if err = a.createMarker(data); err != nil {
			return nil, fmt.Errorf("marker: %w", err)
		}
		rec = &r
	}
	if err := a.hook("after_marker"); err != nil {
		return nil, err
	}
	if !p.configExists {
		s, err := createMonitoringConfigStoreHooked(a.dir, monitoringConfigName, monitoringConfigBinding(b), a.sub("config:"))
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		if err = s.Close(); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
	}
	if err := a.hook("after_config"); err != nil {
		return nil, err
	}
	if !p.reportExists {
		o, err := createReportOutboxHooked(a.dir, monitoringReportName, b, a.sub("report:"))
		if err != nil {
			return nil, fmt.Errorf("report: %w", err)
		}
		if err = o.Close(); err != nil {
			return nil, fmt.Errorf("report: %w", err)
		}
	}
	if err := a.hook("after_report"); err != nil {
		return nil, err
	}
	active := *rec
	active.Phase = monitoringPhaseActive
	final, err := encodeMonitoringActivation(active)
	if err != nil {
		return nil, err
	}
	if err = a.replaceMarker(data, final); err != nil {
		return nil, fmt.Errorf("marker: %w", err)
	}
	if err = a.hook("after_active"); err != nil {
		return nil, err
	}
	return final, nil
}

// writeTemp writes data to a new private temporary file, syncs and closes
// it. On error the temporary file is removed.
func (a *monitoringActivation) writeTemp(data []byte, prefix string) (string, fileIdent, error) {
	tmp := randomName()
	fd := int(a.dir.f.Fd())
	f, err := a.dir.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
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
	if err = a.hook(prefix + "write"); err != nil {
		return fail(err)
	}
	if _, err = f.Write(data); err != nil {
		return fail(err)
	}
	if err = a.hook(prefix + "sync"); err != nil {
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

// createMarker publishes the activating marker with linkat (create-new,
// never replacing any entry), removes the temporary name and syncs the
// directory.
func (a *monitoringActivation) createMarker(data []byte) error {
	tmp, _, err := a.writeTemp(data, "marker_create:")
	if err != nil {
		return err
	}
	fd := int(a.dir.f.Fd())
	if err = a.hook("marker_create:link"); err == nil {
		err = linkat(fd, tmp, fd, monitoringActivationName)
	}
	if err != nil {
		syscall.Unlinkat(fd, tmp)
		return err
	}
	if err = a.hook("marker_create:unlink"); err == nil {
		err = syscall.Unlinkat(fd, tmp)
	}
	if err == nil {
		if err = a.hook("marker_create:dirsync"); err == nil {
			err = a.dir.f.Sync()
		}
	}
	return err
}

// replaceMarker replaces the marker holding exactly old by next (rename and
// directory sync). The current entry is checked first (safe, one link,
// exactly old) so that nothing else is ever replaced.
func (a *monitoringActivation) replaceMarker(old, next []byte) error {
	e := readMonitoringEntry(a.dir, monitoringActivationName, monitoringActivationMax)
	if e.Class != "" {
		return fmt.Errorf("marker %s: %v", e.Class, e.Err)
	}
	if !bytes.Equal(e.Data, old) {
		return errors.New("marker changed")
	}
	tmp, _, err := a.writeTemp(next, "marker_active:")
	if err != nil {
		return err
	}
	fd := int(a.dir.f.Fd())
	if err = a.hook("marker_active:rename"); err != nil {
		syscall.Unlinkat(fd, tmp)
		return err
	}
	if err = syscall.Renameat(fd, tmp, fd, monitoringActivationName); err != nil {
		return err
	}
	if err = a.hook("marker_active:dirsync"); err == nil {
		err = a.dir.f.Sync()
	}
	return err
}
