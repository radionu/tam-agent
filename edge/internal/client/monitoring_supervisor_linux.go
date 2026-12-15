//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// Supervisor startup and status of monitoring (F12-S4H2D1, contract F12-S4H2
// §3.3, §5-§8, Slice 4 startup/status part).
//
// runSupervisor calls startMonitoring once, after the broker loaded its
// state and while it holds the instance's control.lock, and before the IPC
// socket exists. Startup classifies the monitoring entries read-only
// (classifyMonitoring). Only an active binding opens anything: the EXISTING
// config store, then the EXISTING report outbox (each under its storage
// lock), a guard handle and the report cycle, all on the broker's identical
// control directory handle. Every other classification leaves monitoring
// idle with nothing opened for writing, no lock file created and no request.
// Nothing here creates, initializes, resets or repairs monitoring state; a
// failure leaves monitoring idle for this process (a restart classifies
// again). Startup never fails the broker.
//
// "active" means the local on-disk activation is complete (marker active,
// both files valid for the enrolled binding, no guard) and both stores are
// open with a report cycle constructed. Since F12-S4H2D2 the supervisor loop
// runs one tick per pass (tick) and the root-only monitoring_continue IPC
// operation records an operator continuation (continueRetry); see
// monitoring_tick_linux.go for what a tick may fetch, reserve and send.
// Since F12-S4H2D3 an active binding also has runtime facts
// (monitoring_runtime_linux.go): the runtime peer declares its stop-only
// capabilities and acknowledges instructions over IPC, and the tick uses
// that evidence.
//
// Locks. statusMu is a leaf held only to copy fields; it is never held with
// another lock or across I/O. Status takes statusMu, then the cycle's status
// leaf, then (separately, in the IPC handler) the broker mutex; it never
// takes the cycle mutex or a store mutex and does no I/O. tick and
// continueRetry copy the cycle under statusMu, release it, and then try the
// cycle mutex without waiting. Close takes the cycle mutex (waiting for a
// running tick or continuation), stops the cycle for good and then releases
// the outbox and config store locks; the supervisor releases control.lock
// after it. A tick or continuation that starts after Close finds the cycle
// stopped and touches no store.

const (
	// States of the status member besides the classification states.
	monitoringStateUnavailable = "unavailable" // not running in this process; nothing opened
	monitoringStateBlocked     = "blocked"     // active binding under the instance's D5 block

	monitoringReasonNotStarted = "not_started" // no startup in this broker
	monitoringReasonClosed     = "closed"      // supervisor shutting down
	monitoringReasonNoBinding  = "no_enrolled_binding"
	monitoringReasonCycle      = "report_cycle_refused"
	monitoringEntryClassBusy   = "busy"        // storage lock held by another open handle
	monitoringEntryClassOpen   = "open_failed" // operational open error; content classifies valid
)

// monitoringSupervisor is the monitoring component of one supervisor
// process. Its fields are written by startup before the component is
// published and afterwards only by Close.
type monitoringSupervisor struct {
	statusMu sync.Mutex // leaf
	state    string
	reason   string
	guard    *monitoringGuardRecord // decoded guard of a held classification (evidence only)
	cycle    *monitoringReportCycle // active binding only
	closed   bool

	closeMu sync.Mutex // serializes Close
	config  *monitoringConfigStore
	outbox  *reportOutbox

	// Set before the component is used and never changed afterwards.
	// runtime holds the authenticated runtime facts of an active binding
	// (nil otherwise) and facts is what a tick uses: runtime in the program,
	// a declared fixture in some tests. wall is the wall clock of a tick and
	// of a continuation's informational at_local; log receives the operator
	// continuation audit line.
	runtime *monitoringRuntimeFacts
	facts   monitoringFacts
	wall    func() time.Time
	log     io.Writer
}

// monitoringStatusView is a copied snapshot for one status answer.
type monitoringStatusView struct {
	State  string
	Reason string
	Guard  *monitoringGuardRecord
	Report *monitoringReportStatus // active binding only
}

// startMonitoring starts monitoring for the loaded broker b and publishes it
// as b.monitoring. The caller holds control.lock and has not started IPC.
func (b *managedBroker) startMonitoring() *monitoringSupervisor {
	return b.startMonitoringWith(nil, nil)
}

// startMonitoringWith is startMonitoring with an injected monotonic clock
// for the report cycle (nil: the process clock) and a test-only fault hook
// (always nil in the program) called before each open; an error returned by
// it is that open's error.
func (b *managedBroker) startMonitoringWith(elapsed func() time.Duration, fault func(point string) error) *monitoringSupervisor {
	m := &monitoringSupervisor{wall: time.Now, log: os.Stderr}
	m.start(b, elapsed, fault)
	b.monitoring = m
	return m
}

func (m *monitoringSupervisor) set(state, reason string, guard *monitoringGuardRecord) {
	m.statusMu.Lock()
	m.state, m.reason, m.guard = state, reason, guard
	m.statusMu.Unlock()
}

func (m *monitoringSupervisor) start(b *managedBroker, elapsed func() time.Duration, fault func(string) error) {
	hook := func(point string) error {
		if fault != nil {
			return fault(point)
		}
		return nil
	}
	b.mu.Lock()
	d := b.control
	bnd := reportOutboxBinding{DeviceID: b.state.DeviceID, RegistrationID: b.state.RegistrationID}
	b.mu.Unlock()
	if d == nil || d.f == nil || checkReportBinding(bnd) != nil {
		m.set(monitoringStateUnavailable, monitoringReasonNoBinding, nil)
		return
	}
	cls := classifyMonitoring(d, bnd)
	if cls.State != monitoringStateActive {
		m.set(cls.State, cls.Reason, cls.Guard)
		return
	}

	// Active: open the existing stores in the fixed order, never creating.
	cb := monitoringConfigBinding(bnd)
	err := hook("config_open")
	var cs *monitoringConfigStore
	if err == nil {
		cs, err = openMonitoringConfigStore(d, monitoringConfigName, cb)
	}
	if err != nil {
		m.openFailed(d, bnd, monitoringFileClassConfig, err)
		return
	}
	var o *reportOutbox
	if err = hook("report_open"); err == nil {
		o, err = openReportOutbox(d, monitoringReportName, bnd)
	}
	if err != nil {
		cs.Close()
		m.openFailed(d, bnd, monitoringFileClassReport, err)
		return
	}
	var c *monitoringReportCycle
	g, err := newMonitoringGuard(d, bnd)
	if err == nil {
		if err = hook("cycle"); err == nil {
			c, err = newMonitoringReportCycle(b, o, g, elapsed)
		}
	}
	if err != nil {
		o.Close()
		cs.Close()
		m.set(monitoringStateUnavailable, monitoringReasonCycle, nil)
		return
	}
	// The construction stops the handle only when a guard entry appeared
	// after classification; nothing was written. Stay held and idle.
	if c.stopped != nil {
		o.Close()
		cs.Close()
		m.set(monitoringStateHeld, monitoringReasonGuard, inspectMonitoringGuard(d, bnd).Record)
		return
	}
	// Runtime facts with the instruction of the opened state; the block is
	// the broker's restored D5 block.
	rf := newMonitoringRuntimeFacts(b, bnd, elapsed)
	rf.held = c.halted.Load
	if st, err := cs.Snapshot(); err == nil {
		rf.Instruct(st, c.blockedNow())
	}
	m.statusMu.Lock()
	m.state, m.reason, m.cycle = monitoringStateActive, "", c
	m.statusMu.Unlock()
	m.config, m.outbox = cs, o
	m.runtime, m.facts = rf, rf
}

// openFailed records a failed open after an active classification. Nothing
// else is opened and nothing is created. A busy storage lock is
// unavailable (another open handle; a restart classifies again). Otherwise
// the file is classified again read-only: a content class (missing, unsafe,
// unreadable, invalid) is recovery_required as in the classification; a file
// that now classifies valid was an operational failure (unavailable).
func (m *monitoringSupervisor) openFailed(d *managedDir, b reportOutboxBinding, file string, err error) {
	if errors.Is(err, syscall.EWOULDBLOCK) {
		m.set(monitoringStateUnavailable, file+":"+monitoringEntryClassBusy, nil)
		return
	}
	var e monitoringEntryRead
	if file == monitoringFileClassConfig {
		_, e = readMonitoringConfigFile(d, b)
	} else {
		_, e = readMonitoringReportFile(d, b)
	}
	if e.Class != "" {
		m.set(monitoringStateRecovery, file+":"+e.Class, nil)
		return
	}
	m.set(monitoringStateUnavailable, file+":"+monitoringEntryClassOpen, nil)
}

// Close stops monitoring for this process: it waits for a running cycle,
// stops the cycle for good, then releases the outbox and the config store
// (reverse order of opening). Idempotent; safe with concurrent Status.
func (m *monitoringSupervisor) Close() error {
	if m == nil {
		return nil
	}
	m.closeMu.Lock()
	defer m.closeMu.Unlock()
	m.statusMu.Lock()
	done := m.closed
	m.closed = true
	c := m.cycle
	m.statusMu.Unlock()
	if done {
		return nil
	}
	if c != nil {
		c.cycleMu.Lock()
		c.stop(errors.New(monitoringReasonClosed))
		defer c.cycleMu.Unlock()
	}
	var errs []error
	if m.outbox != nil {
		errs = append(errs, m.outbox.Close())
	}
	if m.config != nil {
		errs = append(errs, m.config.Close())
	}
	return errors.Join(errs...)
}

// active returns the report cycle of an active, open component, or nil.
func (m *monitoringSupervisor) active() *monitoringReportCycle {
	if m == nil {
		return nil
	}
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.closed {
		return nil
	}
	return m.cycle
}

// tick runs the monitoring part of one supervisor loop pass (F12-S4H2D2):
// nothing without an active binding, else one report cycle Tick on the open
// config store with the runtime facts (F12-S4H2D3). It never waits
// for an operator continuation (busy) and is never fatal to the broker; the
// error only reports what happened in this pass.
func (m *monitoringSupervisor) tick(ctx context.Context) (monitoringTickResult, error) {
	c := m.active()
	if c == nil {
		return monitoringTickResult{}, nil
	}
	return c.Tick(ctx, m.config, m.facts, m.wall)
}

var (
	errMonitoringContinueUnavailable = errors.New("monitoring continuation refused: monitoring not active")
	errMonitoringContinueBusy        = errors.New("monitoring continuation refused: busy")
)

// continueRetry is the root-only monitoring_continue operation (contract
// §6): one explicit continuation of the exhausted retry episode of exactly
// the head named by the request. It never waits: while a tick runs it is
// refused as busy and nothing is queued. The report cycle refuses another
// head, a budget that is not exhausted, an intervention, an invalid reason
// and a peer other than root before any guard or write; the continuation
// itself commits inside a guard of op continue and sends nothing. at_local
// is this host's wall time (informational) and peer_uid the socket peer's
// uid. The answer is the committed retry ledger; the audit line names ids,
// code and reason.
func (m *monitoringSupervisor) continueRetry(reportID string, reportSeq int64, bodySHA256, reason string, peerUID int) (map[string]any, error) {
	c := m.active()
	if c == nil {
		return nil, errMonitoringContinueUnavailable
	}
	sent := reportSentHead{DeviceID: c.binding.DeviceID, RegistrationID: c.binding.RegistrationID, ReportID: reportID, ReportSeq: reportSeq, BodySHA256: bodySHA256}
	rt, err := c.Continue(sent, reason, m.wall().Format(time.RFC3339), int64(peerUID))
	switch {
	case errors.Is(err, errMonitoringCycleBusy):
		return nil, errMonitoringContinueBusy
	case err != nil:
		return nil, fmt.Errorf("monitoring continuation refused: %w", err)
	}
	fmt.Fprintf(m.log, "monitoring continuation: report_id %s report_seq %d code %s continuation %d reason %q\n",
		reportID, reportSeq, rt.Code, rt.Continuations, reason)
	out := retryMember(rt, 0)
	out["report_id"], out["report_seq"], out["body_sha256"] = reportID, reportSeq, bodySHA256
	return out, nil
}

// view copies the status of m. It takes only status leaf mutexes and does
// no I/O. A nil component (no startup) is unavailable.
func (m *monitoringSupervisor) view() monitoringStatusView {
	if m == nil {
		return monitoringStatusView{State: monitoringStateUnavailable, Reason: monitoringReasonNotStarted}
	}
	m.statusMu.Lock()
	v := monitoringStatusView{State: m.state, Reason: m.reason}
	if m.guard != nil {
		g := *m.guard
		v.Guard = &g
	}
	c, closed := m.cycle, m.closed
	m.statusMu.Unlock()
	if closed {
		return monitoringStatusView{State: monitoringStateUnavailable, Reason: monitoringReasonClosed}
	}
	if c != nil {
		rs := c.snapshot()
		v.Report = &rs
		if rs.State == "stopped" {
			// A cycle stops for good when its guard is held, retained or
			// uncertain or its outbox handle became invalid.
			v.State, v.Reason = monitoringStateHeld, rs.Reason
		}
	}
	return v
}

// member is the status member "monitoring" of the view. blocked and code
// are the broker's D5 block, read by the caller under the broker mutex. The
// block shows only for an active binding: a guard (held), the
// classification of an inactive binding and an unavailable component come
// first (§3.3 guard first); the block itself is the legacy
// intervention_required member.
func (v monitoringStatusView) member(blocked bool, code string) map[string]any {
	state, reason := v.State, v.Reason
	if state == monitoringStateActive && blocked {
		state, reason = monitoringStateBlocked, code
	}
	out := map[string]any{
		"state": state, "reason": nil, "guard": nil, "report_seq": nil, "pending_report_id": nil,
		"pending_report_seq": nil, "intervention": nil, "retry": nil,
	}
	if reason != "" {
		out["reason"] = reason
	}
	if g := v.Guard; g != nil {
		guard := map[string]any{"op": g.Op, "at": nil}
		if at, ok := mwFormatTime(g.AtMs); ok {
			guard["at"] = at
		}
		out["guard"] = guard
	}
	r := v.Report
	if r == nil {
		return out
	}
	out["report_seq"] = r.ReportSeq
	if r.PendingReportID != "" {
		out["pending_report_id"], out["pending_report_seq"] = r.PendingReportID, r.PendingReportSeq
	}
	if r.Intervention != "" {
		out["intervention"] = r.Intervention
	}
	if rt := r.Retry; rt != nil {
		out["retry"] = retryMember(*rt, r.NextSendIn)
	}
	return out
}

// retryMember is the status form of a retry ledger; next is the remaining
// retry delay (rounded up to whole seconds).
func retryMember(rt reportRetry, next time.Duration) map[string]any {
	var auth any
	if a := rt.Authorization; a != nil {
		auth = map[string]any{
			"seq": a.Seq, "reason": a.Reason, "at_local": a.AtLocal, "report_id": a.ReportID,
			"report_seq": a.ReportSeq, "body_sha256": a.BodySHA256, "peer_uid": a.PeerUID,
		}
	}
	return map[string]any{
		"code": rt.Code, "sends": rt.Sends, "budget": int64(reportRetryBudget), "exhausted": rt.exhausted(),
		"continuations": rt.Continuations, "next_send_in_s": int64((next + time.Second - 1) / time.Second),
		"authorization": auth,
	}
}
