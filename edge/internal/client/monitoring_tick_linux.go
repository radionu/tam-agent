//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// One supervisor monitoring tick (F12-S4H2D2, contract F12-S4H2 §4, §5.6,
// §7, §8; Slice 4 loop part).
//
// The supervisor calls Tick once per loop pass, after the broker's poll and
// apply. Under the cycle mutex (taken with TryLock, so a running operator
// continuation makes the tick return busy) one tick runs, in order:
//
//  1. C-cfg, only when runtime capabilities are declared: one signed
//     GET /monitoring-config through the single-attempt broker entry, the
//     strict response mapping and the pure reducer. A reduction that changes
//     the state is committed to the existing config store inside a guard of
//     op config. The GET itself is not protected (§4.1).
//  2. The instruction derived from the stored state (after step 1) and the
//     block is published to the runtime facts (Instruct).
//  3. With an empty slot and no intervention: C-res, only when runtime
//     capabilities and a statement source exist and the accepted report
//     basis of the stored config state is reportable. The statement must
//     name exactly the basis pair and the declared capabilities, must differ
//     from the newest held statement (compareReportKey) and is reserved
//     inside a guard of op reserve. Nothing is sent in the same tick.
//  4. With a pending head: the existing guarded send cycle (flush).
//
// Since F12-S4H2D3 the program's facts are the authenticated declarations
// of the managed runtime (monitoring_runtime_linux.go): stop-only
// capabilities and acknowledged stop instructions in protocol 1; since
// F12-S4I3 also the runtime's actual capabilities, acknowledged run
// instructions and their item states in protocol 2 (monitoring_run_linux.go).
// Without a valid current
// declaration steps 1 and 3 do not run. Nothing here manufactures
// capabilities, statements, running facts, acknowledgements or decisions;
// D4 decision_pending publishes no instruction and is never consumed.
//
// A tick sends at most one configuration request and one report request,
// each handed to the HTTP client at most once (exchangeOnce). The broker's
// D5 block, a held or stopped handle, a busy cycle and a canceled context
// send and write nothing; a cancellation during the configuration request
// skips the report step.

// monitoringConfigPath is the signed endpoint of monitoring configuration.
const monitoringConfigPath = "/monitoring-config"

// monitoringFacts is a source of runtime facts for a tick: the runtime's
// authenticated declarations in the program (monitoringRuntimeFacts), a
// declared fixture in some tests, or nil (none).
type monitoringFacts interface {
	// Capabilities returns what the current runtime declares it can run,
	// or nil when nothing valid is declared now.
	Capabilities(ctx context.Context) *monitoringCapabilities
	// Instruct publishes the instruction for the stored config state st
	// and the broker block.
	Instruct(st monitoringConfigState, blocked bool)
	// Statement returns what the runtime states about the stored config
	// state st under the declared capabilities, given the reportable basis
	// derived from them, or false when there is nothing to state.
	Statement(ctx context.Context, st monitoringConfigState, caps monitoringCapabilities, basis monitoringReportBasis) (monitoringStatement, bool)
}

// monitoringTickResult reports one tick. Config is the effect of a reduced
// configuration answer (zero when none was reduced); ConfigCommitted means
// that effect was committed. Reserved is the head reserved by this tick.
// Flush is the outcome of the report part: idle with an empty slot, else
// what the send cycle did.
type monitoringTickResult struct {
	ConfigAttempts  int
	Config          monitoringConfigEffect
	ConfigCommitted bool
	Reserved        *reportPending
	Flush           monitoringFlushResult
}

// Attempts is the number of requests this tick handed to the HTTP client.
func (r monitoringTickResult) Attempts() int { return r.ConfigAttempts + r.Flush.Attempts }

// Tick runs one monitoring tick. cs is the open config store of the same
// binding, facts the runtime facts (nil: none) and now the wall clock used
// to check answer validity and to date a reserved report (never for a
// retry decision). It never waits for another cycle and never sleeps.
//
// The error is non-nil only for what happened in this tick: a local fault
// or a new stop. A handle that was already stopped returns outcome stopped
// and no error, so a stopped handle is reported once.
func (c *monitoringReportCycle) Tick(ctx context.Context, cs *monitoringConfigStore, facts monitoringFacts, now func() time.Time) (monitoringTickResult, error) {
	if !c.cycleMu.TryLock() {
		return monitoringTickResult{Flush: monitoringFlushResult{Outcome: monitoringFlushBusy}}, errMonitoringCycleBusy
	}
	defer c.cycleMu.Unlock()
	if c.stopped != nil {
		return monitoringTickResult{Flush: monitoringFlushResult{Outcome: monitoringFlushStopped}}, nil
	}
	if now == nil {
		now = time.Now
	}
	res, err := c.tick(ctx, cs, facts, now)
	st, serr := c.outbox.Status()
	if serr != nil && c.stopped == nil && outboxUncertain(serr) {
		err = errors.Join(err, c.stop(serr))
	}
	if st.Retry != nil {
		res.Flush.Sends = st.Retry.Sends
	}
	reason := res.Flush.Code
	if err != nil {
		reason = err.Error()
	}
	c.publish(st, reason, res.Flush.Outcome)
	return res, err
}

func (c *monitoringReportCycle) blockedNow() bool {
	c.broker.mu.Lock()
	defer c.broker.mu.Unlock()
	return c.broker.blocked
}

func (c *monitoringReportCycle) tick(ctx context.Context, cs *monitoringConfigStore, facts monitoringFacts, now func() time.Time) (monitoringTickResult, error) {
	var res monitoringTickResult
	if err := ctx.Err(); err != nil {
		// Shutdown: nothing read, written or sent.
		res.Flush.Outcome = monitoringFlushLocalFault
		return res, err
	}
	if err := c.guard.Held(); err != nil {
		res.Flush.Outcome = monitoringFlushStopped
		return res, c.stop(err)
	}
	if c.blockedNow() {
		c.instruct(cs, facts, true)
		res.Flush.Outcome = monitoringFlushBlocked
		return res, nil
	}
	var caps *monitoringCapabilities
	var errs []error
	if facts != nil && cs != nil {
		if caps = facts.Capabilities(ctx); caps != nil {
			if err := checkMonitoringCapabilities(*caps); err != nil {
				caps = nil
				errs = append(errs, fmt.Errorf("monitoring tick: declared capabilities: %w", err))
			}
		}
	}

	// C-cfg.
	if caps != nil {
		err := c.fetchConfig(ctx, cs, *caps, now, &res)
		if c.stopped != nil {
			res.Flush.Outcome = monitoringFlushStopped
			return res, err
		}
		if err != nil {
			errs = append(errs, err)
		}
		if c.blockedNow() {
			c.instruct(cs, facts, true)
			res.Flush.Outcome = monitoringFlushBlocked
			return res, errors.Join(errs...)
		}
		if err = ctx.Err(); err != nil {
			// Canceled during the configuration request: no report step.
			res.Flush.Outcome = monitoringFlushLocalFault
			return res, errors.Join(append(errs, err)...)
		}
	}
	c.instruct(cs, facts, false)

	st, err := c.outbox.Status()
	if err != nil {
		res.Flush.Outcome = monitoringFlushStopped
		return res, errors.Join(append(errs, c.stop(err))...)
	}
	if st.Pending == nil {
		res.Flush.Outcome = monitoringFlushIdle
		if st.Intervention != nil {
			res.Flush.Outcome = monitoringFlushIntervention
		} else if caps != nil {
			// C-res; the new head is sent from the next tick on.
			if err = c.reserveNew(ctx, cs, facts, *caps, st, now, &res); err != nil {
				errs = append(errs, err)
			}
			if c.stopped != nil {
				res.Flush.Outcome = monitoringFlushStopped
			}
		}
		return res, errors.Join(errs...)
	}

	// C-send of the pending head (also reports an intervention, a retry
	// wait or an exhausted budget without sending).
	fr, err := c.flush(ctx)
	res.Flush = fr
	if err != nil {
		errs = append(errs, err)
	}
	return res, errors.Join(errs...)
}

// instruct publishes the instruction of the stored state to the facts.
func (c *monitoringReportCycle) instruct(cs *monitoringConfigStore, facts monitoringFacts, blocked bool) {
	if facts == nil || cs == nil {
		return
	}
	if st, err := cs.Snapshot(); err == nil {
		facts.Instruct(st, blocked)
	}
}

// configHandleInvalid reports whether the config store handle refuses
// further use (an uncertain commit, a stale file or a defect).
func configHandleInvalid(cs *monitoringConfigStore) bool {
	_, err := cs.Snapshot()
	return err != nil
}

// fetchConfig is C-cfg. The request is outside the guard: it changes
// nothing at the Center and a lost answer is fetched again. Only a
// reduction that changes the state commits, inside a guard of op config.
// A commit that failed certainly before its rename clears the guard (the
// answer is fetched again next tick); any other commit failure keeps the
// guard and stops the handle.
func (c *monitoringReportCycle) fetchConfig(ctx context.Context, cs *monitoringConfigStore, caps monitoringCapabilities, now func() time.Time, res *monitoringTickResult) error {
	if err := c.hook("before_config"); err != nil {
		return err
	}
	m, _ := c.broker.exchangeOnce(ctx, http.MethodGet, monitoringConfigPath, nil)
	res.ConfigAttempts = m.Attempts
	in, ok, err := monitoringFetchFromManagement(m, c.binding.DeviceID, c.binding.RegistrationID)
	if err != nil {
		return fmt.Errorf("monitoring config fetch: %w", err)
	}
	if !ok {
		// A local fault before sending, an existing block or a block saved
		// for this answer: no reducer input; the block covers the rest.
		return nil
	}
	st, err := cs.Snapshot()
	if err != nil {
		return c.stop(err)
	}
	at := now()
	next, eff, err := reduceMonitoringConfig(st, in, &caps, at)
	if err != nil {
		return fmt.Errorf("monitoring config fetch: %w", err)
	}
	res.Config = eff
	if !eff.Changed {
		return nil
	}

	// Write-ahead guard before the commit.
	if err = c.guard.Establish(monitoringGuardOpConfig, nil); err != nil {
		if errors.Is(err, errMonitoringGuardNotEstablished) {
			return err
		}
		return c.stop(err)
	}
	if err = c.hook("config_commit"); err != nil {
		// Certain: nothing was written.
		if cerr := c.clear(); cerr != nil {
			return cerr
		}
		return err
	}
	got, err := cs.Apply(in, &caps, at)
	if err != nil {
		if configHandleInvalid(cs) {
			return c.retain(err)
		}
		if cerr := c.clear(); cerr != nil {
			return cerr
		}
		return err
	}
	after, serr := cs.Snapshot()
	if serr != nil || got != eff || !sameMonitoringConfigState(after, next) {
		return c.retain(errors.Join(errors.New("monitoring config fetch: committed effect differs from the reduction"), serr))
	}
	res.ConfigCommitted = true
	return c.clear()
}

// monitoringBasisResult maps each reportable basis kind to the only report
// result that may be stated about it. Other kinds (none, unavailable:
// no_runtime, decision_pending_q_c1, pending_adoption) are not reported.
var monitoringBasisResult = map[string]string{
	monitoringBasisWithheld:         "withheld",
	monitoringBasisRejected:         "rejected",
	monitoringBasisAppliedCandidate: "applied",
}

// checkTickStatement refuses a statement that does not name exactly the
// basis pair, the declared capabilities and the result of the basis (and,
// for rejected, its code).
func checkTickStatement(s monitoringStatement, caps monitoringCapabilities, basis monitoringReportBasis) error {
	fail := func(what string) error {
		return errors.New("monitoring tick: statement " + what + " differs from the basis")
	}
	if s.Config.Seq != basis.ConfigSeq || s.Config.SHA256 != basis.ConfigSHA256 {
		return fail("config pair")
	}
	if string(mwCanonical(s.Capabilities.wire())) != string(mwCanonical(caps.wire())) {
		return fail("capabilities")
	}
	if s.Result != monitoringBasisResult[basis.Kind] {
		return fail("result")
	}
	if basis.Kind == monitoringBasisRejected && (s.Error == nil || s.Error.Code != basis.Code) {
		return fail("error code")
	}
	return nil
}

// reserveNew is C-res for an empty slot without intervention (st).
func (c *monitoringReportCycle) reserveNew(ctx context.Context, cs *monitoringConfigStore, facts monitoringFacts, caps monitoringCapabilities, st reportOutboxStatus, now func() time.Time, res *monitoringTickResult) error {
	cfg, err := cs.Snapshot()
	if err != nil {
		return c.stop(err)
	}
	// The block was checked under this cycle; the instruction is not used.
	_, basis, err := deriveMonitoringInstruction(cfg, &caps, false)
	if err != nil {
		return fmt.Errorf("monitoring tick: %w", err)
	}
	if _, ok := monitoringBasisResult[basis.Kind]; !ok {
		return nil
	}
	s, ok := facts.Statement(ctx, cfg.clone(), caps, basis)
	if !ok {
		return nil
	}
	if err = checkTickStatement(s, caps, basis); err != nil {
		return err
	}
	key, err := monitoringReportKey(s)
	if err != nil {
		return fmt.Errorf("monitoring tick: %w", err)
	}
	if _, delta, err := compareReportKey(st, key); err != nil {
		return fmt.Errorf("monitoring tick: %w", err)
	} else if delta == reportKeySame {
		return nil
	}

	if err = c.guard.Establish(monitoringGuardOpReserve, nil); err != nil {
		if errors.Is(err, errMonitoringGuardNotEstablished) {
			return err
		}
		return c.stop(err)
	}
	p, err := c.outbox.Reserve(s, now().UnixMilli())
	if err != nil {
		if outboxUncertain(err) {
			return c.retain(err)
		}
		// Refused or failed before the rename: nothing written.
		if cerr := c.clear(); cerr != nil {
			return cerr
		}
		return err
	}
	res.Reserved = &p
	return c.clear()
}
