//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// One guarded monitoring-report send cycle (F12-S4H2B, contract F12-S4H2
// §4-§5 and the G-N5 accounting refinement).
//
// monitoringReportCycle sends the pending head of one report outbox at most
// once per call, inside a write-ahead guard, and applies the mapped answer
// to the outbox. Since F12-S4H2D1 the supervisor constructs one at startup
// for an active binding and reads its status snapshot; since F12-S4H2D2 its
// loop runs Tick (monitoring_tick_linux.go, which fetches configuration and
// reserves a new report only with declared runtime facts and otherwise runs
// this send step) and the root-only monitoring_continue IPC operation calls
// Continue. Nothing here assembles a report.
//
// Accounting. Every request carrying the head goes through exchangeOnce,
// which hands at most one request to the HTTP client (no clock retry; a
// valid clock_skew answer only stores the offset). Inside a retry episode
// each such call is preceded in the same cycle by a committed ReserveSend
// permit, so one authorization permits at most reportRetryBudget calls. A
// local failure after the permit may consume it without sending.
//
// Time. Retry delays use only the injected monotonic elapsed time of this
// handle; no wall-clock value takes part in a decision. A new handle (a
// restart) waits the full delay of the persisted send count again.
//
// Locks. cycleMu is held for one whole Flush or Continue and taken with
// TryLock, so a second caller gets errMonitoringCycleBusy instead of
// waiting. The outbox, broker and status leaf mutexes are taken inside
// cycleMu for one call each and never held across the exchange. Status
// never takes cycleMu.

// reportRetryDelayMax caps the delay between two sends of an episode.
const reportRetryDelayMax = 15 * time.Minute

// monitoringReportPath is the signed endpoint of monitoring reports.
const monitoringReportPath = "/monitoring-reports"

var (
	// errMonitoringCycleBusy: another Flush or Continue of this handle runs;
	// nothing was read or written. The caller may try again later.
	errMonitoringCycleBusy = errors.New("monitoring report cycle: busy")
	// errMonitoringStopped: monitoring stopped for this handle (a guard is
	// held or was retained, or the outbox handle is invalid). No further
	// protected step runs in this process.
	errMonitoringStopped = errors.New("monitoring report cycle: stopped")
)

// reportRetryDelay is the minimum delay before the next send of an episode
// whose current authorization has made sends requests: 0 without a send,
// then 60, 120, 240, 480 s, capped at 15 min.
func reportRetryDelay(sends int64) time.Duration {
	if sends <= 0 {
		return 0
	}
	d := time.Minute
	for i := int64(1); i < sends; i++ {
		d *= 2
		if d >= reportRetryDelayMax {
			return reportRetryDelayMax
		}
	}
	return d
}

// monitoringFlushOutcome is what one Flush did. The zero value is invalid.
type monitoringFlushOutcome int

const (
	monitoringFlushIdle           monitoringFlushOutcome = iota + 1 // no pending head; nothing sent
	monitoringFlushBusy                                             // another cycle or continuation runs; nothing done
	monitoringFlushStopped                                          // monitoring stopped for this handle; nothing sent
	monitoringFlushBlocked                                          // broker block (existing, or saved for this answer)
	monitoringFlushIntervention                                     // durable intervention (existing, or recorded for this answer)
	monitoringFlushRetryWait                                        // retry delay not elapsed; nothing sent
	monitoringFlushRetryExhausted                                   // budget exhausted; explicit continuation required
	monitoringFlushNotEstablished                                   // guard certainly not established; nothing done
	monitoringFlushLocalFault                                       // a local step failed with certain outcome; nothing sent
	monitoringFlushACK                                              // acknowledgement applied: head dequeued
	monitoringFlushRefused                                          // binding refusal recorded; retry episode waits
	monitoringFlushCapacity                                         // capacity refusal; head kept
	monitoringFlushNoChange                                         // sent or attempted; no answer the outbox models
)

func (o monitoringFlushOutcome) String() string {
	names := []string{"invalid", "idle", "busy", "stopped", "blocked", "intervention", "retry_wait", "retry_exhausted",
		"guard_not_established", "local_fault", "ack", "refused", "capacity", "no_change"}
	if o < 0 || int(o) >= len(names) {
		return "invalid"
	}
	return names[o]
}

// monitoringFlushResult reports one Flush. Attempts is the number of
// requests this cycle handed to the HTTP client (0 or 1). Code is the
// refusal or block code of the answer, if any. Sends is the persisted send
// count of the current authorization after the cycle (0 without episode).
type monitoringFlushResult struct {
	Outcome  monitoringFlushOutcome
	Attempts int
	Code     string
	Sends    int64
}

// monitoringReportStatus is a copied snapshot for display. It never makes a
// report sendable and is never shared with the handle.
type monitoringReportStatus struct {
	State            string // idle, pending, sending, retry_wait, retry_exhausted, intervention, blocked, stopped
	Reason           string // stop reason, last fault or refusal code
	ReportSeq        int64
	PendingReportID  string
	PendingReportSeq int64
	Intervention     string
	Retry            *reportRetry
	Budget           int64
	NextSendIn       time.Duration // retry episode only; 0 when eligible
	Last             monitoringFlushOutcome
}

// monitoringReportCycle is one process's report cycle for one enrolled
// binding: one broker, one open outbox and one guard handle, all of the same
// binding and control directory.
type monitoringReportCycle struct {
	cycleMu sync.Mutex // one Flush or Continue at a time (TryLock only)
	broker  *managedBroker
	outbox  *reportOutbox
	guard   *monitoringGuard
	binding reportOutboxBinding
	elapsed func() time.Duration // monotonic time of this handle

	// Under cycleMu.
	notBefore time.Duration // retry episode: earliest next send
	stopped   error         // sticky

	// halted mirrors stopped != nil for readers outside cycleMu (the runtime
	// facts, F12-S4I3): a durable hold offers no run instruction.
	halted atomic.Bool

	statusMu        sync.Mutex // leaf; never held with another lock
	status          monitoringReportStatus
	statusNotBefore time.Duration

	// Test-only hook; always nil in the program. Called at the named points
	// of a cycle and may return an error or end the process.
	fault func(point string) error
}

// newMonitoringReportCycle checks that broker, outbox and guard belong to
// the same enrolled binding and control directory, stops the handle when a
// guard entry is already present, and anchors the retry delay of a pending
// episode at its full value (a restart never shortens it). elapsed must be
// a monotonic clock; nil uses the process monotonic clock from now.
//
// The control directory is a capability: the broker's control directory,
// the outbox directory and the guard directory must be the identical
// *managedDir handle. Another handle is rejected even when it names the same
// directory or carries the same binding, and so is a broker without a valid
// control directory. A rejected construction touches no file.
func newMonitoringReportCycle(b *managedBroker, o *reportOutbox, g *monitoringGuard, elapsed func() time.Duration) (*monitoringReportCycle, error) {
	if b == nil || o == nil || g == nil {
		return nil, errors.New("monitoring report cycle: missing component")
	}
	b.mu.Lock()
	bb := reportOutboxBinding{b.state.DeviceID, b.state.RegistrationID}
	bd := b.control
	b.mu.Unlock()
	if bd == nil || bd.f == nil {
		return nil, errors.New("monitoring report cycle: broker without control directory")
	}
	o.mu.Lock()
	ob := o.st.Binding
	o.mu.Unlock()
	if err := checkReportBinding(bb); err != nil {
		return nil, err
	}
	if ob != bb || g.binding != bb || o.dir != g.dir || bd != o.dir {
		return nil, errors.New("monitoring report cycle: components of another binding or directory")
	}
	if elapsed == nil {
		start := time.Now()
		elapsed = func() time.Duration { return time.Since(start) }
	}
	c := &monitoringReportCycle{broker: b, outbox: o, guard: g, binding: bb, elapsed: elapsed}
	// Any entry under the guard name (a guard left by a killed cycle, a
	// recovery guard or anything else) stops this handle for good. It is
	// only looked at, never read for a decision, adopted or removed.
	if inspectMonitoringGuard(o.dir, bb).Present {
		c.stop(errors.New(monitoringGuardHeldPresent))
	}
	st, err := o.Status()
	if err != nil {
		return nil, err
	}
	if st.Retry != nil {
		c.notBefore = c.elapsed() + reportRetryDelay(st.Retry.Sends)
	}
	c.publish(st, "", 0)
	return c, nil
}

func (c *monitoringReportCycle) hook(point string) error {
	if c.fault != nil {
		return c.fault(point)
	}
	return nil
}

// stop makes the handle stopped for good and returns the error.
func (c *monitoringReportCycle) stop(cause error) error {
	if c.stopped == nil {
		c.stopped = fmt.Errorf("%w: %w", errMonitoringStopped, cause)
		c.halted.Store(true)
	}
	return c.stopped
}

// retain keeps the established guard (an uncertain step or an unapplied
// answer) and stops the handle.
func (c *monitoringReportCycle) retain(cause error) error {
	if err := c.guard.Retain(); err != nil && !errors.Is(err, errMonitoringGuardHeld) {
		cause = errors.Join(cause, err)
	}
	return c.stop(cause)
}

// clear removes this cycle's guard after every step ended certain. A failed
// clear stops the handle.
func (c *monitoringReportCycle) clear() error {
	if err := c.hook("before_clear"); err != nil {
		return c.retain(err)
	}
	if err := c.guard.Clear(); err != nil {
		return c.stop(err)
	}
	return nil
}

// outboxUncertain reports whether an outbox error leaves its state
// uncertain (from the rename on) or the handle unusable.
func outboxUncertain(err error) bool {
	return errors.Is(err, errReportUncertain) || errors.Is(err, errReportHandleInvalid)
}

// Flush runs one cycle. It never waits for another cycle (busy) and never
// sleeps. The error is non-nil when monitoring stopped (errMonitoringStopped)
// or a local step failed; the result says what happened either way.
func (c *monitoringReportCycle) Flush(ctx context.Context) (monitoringFlushResult, error) {
	if !c.cycleMu.TryLock() {
		return monitoringFlushResult{Outcome: monitoringFlushBusy}, errMonitoringCycleBusy
	}
	defer c.cycleMu.Unlock()
	res, err := c.flush(ctx)
	st, serr := c.outbox.Status()
	if serr != nil && err == nil && outboxUncertain(serr) {
		err = c.stop(serr)
	}
	if st.Retry != nil {
		res.Sends = st.Retry.Sends
	}
	reason := res.Code
	if err != nil {
		reason = err.Error()
	}
	c.publish(st, reason, res.Outcome)
	return res, err
}

func (c *monitoringReportCycle) flush(ctx context.Context) (monitoringFlushResult, error) {
	r := func(o monitoringFlushOutcome) monitoringFlushResult { return monitoringFlushResult{Outcome: o} }
	if c.stopped != nil {
		return r(monitoringFlushStopped), c.stopped
	}
	if err := c.guard.Held(); err != nil {
		return r(monitoringFlushStopped), c.stop(err)
	}
	c.broker.mu.Lock()
	blocked := c.broker.blocked
	c.broker.mu.Unlock()
	if blocked {
		return r(monitoringFlushBlocked), nil
	}
	st, err := c.outbox.Status()
	if err != nil {
		return r(monitoringFlushStopped), c.stop(err)
	}
	switch {
	case st.Intervention != nil:
		return r(monitoringFlushIntervention), nil
	case st.Pending == nil:
		return r(monitoringFlushIdle), nil
	case st.Retry != nil && st.Retry.exhausted():
		return r(monitoringFlushRetryExhausted), nil
	case st.Retry != nil && c.elapsed() < c.notBefore:
		return r(monitoringFlushRetryWait), nil
	}
	head := *st.Pending
	sent, err := reportSentHeadOf(c.binding, head)
	if err != nil {
		return r(monitoringFlushLocalFault), err
	}

	// Write-ahead guard before the permit and the request.
	if err = c.guard.Establish(monitoringGuardOpSend, &sent); err != nil {
		if errors.Is(err, errMonitoringGuardNotEstablished) {
			return r(monitoringFlushNotEstablished), err
		}
		return r(monitoringFlushStopped), c.stop(err)
	}

	sends, err := c.outbox.ReserveSend(sent)
	if err != nil {
		if outboxUncertain(err) {
			return r(monitoringFlushStopped), c.retain(err)
		}
		// Certain: nothing written and nothing sent.
		out := monitoringFlushLocalFault
		switch {
		case errors.Is(err, errReportRetryExhausted):
			out, err = monitoringFlushRetryExhausted, nil
		case errors.Is(err, errReportIntervention):
			out, err = monitoringFlushIntervention, nil
		}
		if cerr := c.clear(); cerr != nil {
			return r(monitoringFlushStopped), cerr
		}
		return r(out), err
	}
	episode := st.Retry != nil
	c.statusMu.Lock()
	c.status.State = "sending"
	c.statusMu.Unlock()
	if err = c.hook("after_reserve"); err != nil {
		// A permit may have been consumed; no request was sent.
		if episode {
			c.notBefore = c.elapsed() + reportRetryDelay(sends)
		}
		if cerr := c.clear(); cerr != nil {
			return r(monitoringFlushStopped), cerr
		}
		return r(monitoringFlushLocalFault), err
	}

	m, xerr := c.broker.exchangeOnce(ctx, http.MethodPost, monitoringReportPath, head.Body)
	res := monitoringFlushResult{Attempts: m.Attempts, Code: m.Refusal.LegacyCode}
	if m.BlockedCode != "" {
		res.Code = m.BlockedCode
	}
	if err = c.hook("after_exchange"); err != nil {
		res.Outcome = monitoringFlushStopped
		return res, c.retain(err)
	}
	out, ok, merr := reportOutcomeFromManagement(m, sent)
	if merr != nil {
		// No exchange produces such a result: whatever came back is unapplied.
		res.Outcome = monitoringFlushStopped
		return res, c.retain(merr)
	}

	var cycleErr error
	switch {
	case !ok:
		// Nothing the outbox models: no change, nothing left unapplied.
		switch {
		case m.BlockedCode != "" || m.Stage == managementStageBlocked || m.Stage == managementStageBlockSave:
			res.Outcome = monitoringFlushBlocked
		case m.Attempts == 0:
			res.Outcome, cycleErr = monitoringFlushLocalFault, xerr
		default:
			res.Outcome = monitoringFlushNoChange
		}
	case out.Kind == reportResponseACK:
		effect, aerr := c.outbox.ApplyACK(out.ACK)
		switch {
		case aerr == nil && effect == reportACKDequeued:
			res.Outcome = monitoringFlushACK
		case effect == reportACKIntervention && errors.Is(aerr, errReportIntervention):
			res.Outcome = monitoringFlushIntervention
		default:
			if aerr == nil {
				aerr = fmt.Errorf("monitoring report cycle: unexpected acknowledgement effect %d", effect)
			}
			res.Outcome = monitoringFlushStopped
			return res, c.retain(aerr)
		}
	default:
		aerr := c.outbox.ApplyRefusal(sent, out.Code)
		recorded, rerr := c.refusalRecorded(sent, out.Code, aerr)
		if !recorded {
			res.Outcome = monitoringFlushStopped
			return res, c.retain(rerr)
		}
		res.Code = out.Code
		switch out.Code {
		case reportRefusalCapacityExhausted:
			res.Outcome = monitoringFlushCapacity
		case reportInterventionConflict, reportInterventionSeqConflict:
			res.Outcome = monitoringFlushIntervention
		default:
			res.Outcome = monitoringFlushRefused
		}
	}

	// Delay of an episode (opened before or by this answer); none after an
	// acknowledgement and none before any binding refusal.
	if after, serr := c.outbox.Status(); serr == nil && after.Retry != nil && res.Outcome != monitoringFlushACK {
		c.notBefore = c.elapsed() + reportRetryDelay(after.Retry.Sends)
	} else {
		c.notBefore = 0
	}
	if cerr := c.clear(); cerr != nil {
		res.Outcome = monitoringFlushStopped
		return res, cerr
	}
	return res, cycleErr
}

// refusalRecorded checks that ApplyRefusal(sent, code) returned with the
// refusal durably applied (or, for capacity, deliberately not written) and
// not with a persistence failure or a refusal of the context. It reads only
// the committed state.
func (c *monitoringReportCycle) refusalRecorded(sent reportSentHead, code string, err error) (bool, error) {
	if outboxUncertain(err) {
		return false, err
	}
	st, serr := c.outbox.Status()
	if serr != nil {
		return false, errors.Join(err, serr)
	}
	sameHead := st.Pending != nil && st.Pending.ReportID == sent.ReportID && st.Pending.ReportSeq == sent.ReportSeq && st.Pending.BodySHA256 == sent.BodySHA256
	switch code {
	case reportRefusalCapacityExhausted:
		if err == nil && sameHead && st.Intervention == nil {
			return true, nil
		}
	case reportInterventionConflict, reportInterventionSeqConflict:
		if errors.Is(err, errReportIntervention) && sameHead && st.Intervention != nil &&
			st.Intervention.Code == code && st.Intervention.ReportID == sent.ReportID && st.Intervention.ReportSeq == sent.ReportSeq {
			return true, nil
		}
	default:
		if errors.Is(err, errReportRetryWait) && sameHead && st.Intervention == nil && st.Retry != nil &&
			st.Retry.Code == code && st.Retry.ReportID == sent.ReportID && st.Retry.ReportSeq == sent.ReportSeq && st.Retry.BodySHA256 == sent.BodySHA256 {
			return true, nil
		}
	}
	if err == nil {
		err = errors.New("monitoring report cycle: refusal not recorded")
	}
	return false, err
}

// Continue records one explicit continuation of the exhausted retry episode
// of exactly the head named by sent (the monitoring_continue operation). It never waits: while a Flush or another Continue runs it returns
// errMonitoringCycleBusy and nothing is queued. Invalid arguments, another
// head, an intervention or an episode that is not exhausted are refused
// before the guard. Otherwise, inside a guard of op continue, ContinueRetry
// commits the budget reset with its audit record; on success the guard is
// cleared and the next Flush is eligible at once. A recovery or foreign
// guard is never cleared: establishing fails and the handle stops.
func (c *monitoringReportCycle) Continue(sent reportSentHead, reason, atLocal string, peerUID int64) (reportRetry, error) {
	if !c.cycleMu.TryLock() {
		return reportRetry{}, errMonitoringCycleBusy
	}
	defer c.cycleMu.Unlock()
	r, err := c.cont(sent, reason, atLocal, peerUID)
	st, _ := c.outbox.Status()
	why := ""
	if err != nil {
		why = err.Error()
	}
	c.publish(st, why, 0)
	return r, err
}

func (c *monitoringReportCycle) cont(sent reportSentHead, reason, atLocal string, peerUID int64) (reportRetry, error) {
	if c.stopped != nil {
		return reportRetry{}, c.stopped
	}
	if err := c.guard.Held(); err != nil {
		return reportRetry{}, c.stop(err)
	}
	if err := checkReportRetryReason(reason); err != nil {
		return reportRetry{}, err
	}
	if err := checkReportRetryAtLocal(atLocal); err != nil {
		return reportRetry{}, err
	}
	if peerUID != 0 {
		return reportRetry{}, errReportRetryAuthorization
	}
	if err := sent.check(); err != nil {
		return reportRetry{}, err
	}
	st, err := c.outbox.Status()
	if err != nil {
		return reportRetry{}, c.stop(err)
	}
	switch {
	case sent.DeviceID != c.binding.DeviceID || sent.RegistrationID != c.binding.RegistrationID:
		return reportRetry{}, errReportNotSentHead
	case st.Intervention != nil:
		return reportRetry{}, errReportIntervention
	case st.Pending == nil:
		return reportRetry{}, errReportNoPending
	case st.Pending.ReportID != sent.ReportID || st.Pending.ReportSeq != sent.ReportSeq || st.Pending.BodySHA256 != sent.BodySHA256:
		return reportRetry{}, errReportNotSentHead
	case st.Retry == nil || !st.Retry.exhausted():
		return reportRetry{}, errReportRetryNotExhausted
	}
	if err = c.guard.Establish(monitoringGuardOpContinue, &sent); err != nil {
		if errors.Is(err, errMonitoringGuardNotEstablished) {
			return reportRetry{}, err
		}
		return reportRetry{}, c.stop(err)
	}
	r, err := c.outbox.ContinueRetry(sent, reason, atLocal, peerUID)
	if err != nil {
		if outboxUncertain(err) {
			return reportRetry{}, c.retain(err)
		}
		// Refused or failed before the rename: nothing written, nothing sent.
		if cerr := c.clear(); cerr != nil {
			return reportRetry{}, cerr
		}
		return reportRetry{}, err
	}
	c.notBefore = c.elapsed()
	if cerr := c.clear(); cerr != nil {
		return r, cerr
	}
	return r, nil
}

// publish replaces the status snapshot (copies only).
func (c *monitoringReportCycle) publish(st reportOutboxStatus, reason string, last monitoringFlushOutcome) {
	s := monitoringReportStatus{ReportSeq: st.ReportSeq, Reason: reason, Budget: reportRetryBudget, Last: last}
	if st.Pending != nil {
		s.PendingReportID, s.PendingReportSeq = st.Pending.ReportID, st.Pending.ReportSeq
	}
	if st.Intervention != nil {
		s.Intervention = st.Intervention.Code
	}
	if st.Retry != nil {
		rc := st.Retry.clone()
		s.Retry = &rc
	}
	switch {
	case c.stopped != nil:
		s.State = "stopped"
	case st.Intervention != nil:
		s.State = "intervention"
	case st.Pending == nil:
		s.State = "idle"
	case st.Retry != nil && st.Retry.exhausted():
		s.State = "retry_exhausted"
	case st.Retry != nil:
		s.State = "retry_wait"
	default:
		s.State = "pending"
	}
	nb := c.notBefore
	c.statusMu.Lock()
	c.status = s
	c.statusNotBefore = nb
	c.statusMu.Unlock()
}

// Status returns a copy of the last published snapshot. It takes only the
// status leaf mutex and then, separately, the broker mutex; it never waits
// for a running cycle.
func (c *monitoringReportCycle) Status() monitoringReportStatus {
	s := c.snapshot()
	c.broker.mu.Lock()
	blocked := c.broker.blocked
	c.broker.mu.Unlock()
	if blocked && s.State != "stopped" {
		s.State = "blocked"
	}
	return s
}

// snapshot is Status without the broker block: it takes only the status
// leaf mutex, so a caller that already holds or later takes the broker
// mutex (the supervisor status operation) derives the block itself.
func (c *monitoringReportCycle) snapshot() monitoringReportStatus {
	c.statusMu.Lock()
	s := c.status
	nb := c.statusNotBefore
	c.statusMu.Unlock()
	if s.Retry != nil {
		rc := s.Retry.clone()
		s.Retry = &rc
		if s.State == "retry_wait" {
			if left := nb - c.elapsed(); left > 0 {
				s.NextSendIn = left
			}
		}
	}
	return s
}
