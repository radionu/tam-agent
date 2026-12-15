package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Durable host metrics queue and fair sending (F12-S4I1; owner decisions
// D2 and D7, design F12-S4D §3.7-3.8).
//
// D2. Host metrics records are stored in their own durable queue,
// STATE/metrics-spool/, with the heartbeat spool's format and atomicity
// (spool.go) but independent limits, counters and registration binding. The
// queue never shares spool/: metrics pressure can only drop the oldest
// metrics records, never a heartbeat, and heartbeat sequences and the
// heartbeat "spool" statistics describe the heartbeat spool alone, as
// before. The directory is created only when the first eligible record is
// enqueued, so an instance without metrics work has no metrics state. A
// queue that cannot be opened (foreign registration, wrong kind, an invalid
// or unexpected file) is unusable for the process and left as found: it is
// validated read-only before anything, even a leftover temporary file, is
// removed. An error while the queue changes its files or counters also makes
// it unusable for the process (its memory may no longer match the disk); the
// next start recovers from the disk. The heartbeat path is unaffected.
//
// Sending (telemetryScheduler). Batches are metrics-only or heartbeat-only
// and share one paced channel: a fresh heartbeat is always sent first;
// otherwise, while both have work, batches alternate between heartbeats and
// metrics, so a full metrics queue delays a heartbeat by at most one batch
// and a heartbeat backlog cannot starve metrics. Each class splits its own
// batches on 413. Request-level answers that concern the shared intake or
// registration (revoked, inactive, transport, backpressure, clock) apply to
// both classes exactly as for heartbeats. An answer that concerns only the
// metrics batch (the broker's admission refusal, a refused request, a
// single record too large) holds metrics for metricsHold and never stops or
// delays heartbeats. Per-record results are applied as for heartbeats
// (accepted, duplicate, quarantined delete; rejected drops and counts); a
// result for a record that is no longer queued (dropped by the limits while
// its batch was in flight) is ignored.
//
// D7. A sample starts under a ticket (metricsGate.begin: the current
// authorization and its grant generation) and its record is eligible only at
// enqueue: the queue refuses it unless the gate is still in the ticket's
// generation and the record has the ticket's item and configuration version
// at that moment (the commit point, serialized with revocation by the gate
// lock). A revocation, a lapse or a later regrant of the same authorization
// all end the generation. A refused record writes and drops nothing. An
// authorization comes only
// from a trusted running instruction of the current runtime, never from a
// report acknowledgement; it lapses without reconfirmation within
// metricsAuthorizationTTL and is revoked by any stop instruction (including
// the D5 block), by an offered instruction that is absent (D4
// decision_pending) or invalid. A report-only hold does not change the
// instruction and therefore does not end sampling. Delivery is separate:
// records already committed are valid backlog bound to their own
// configuration version and registration and are sent until acknowledged,
// dropped by the limits or rejected, whatever the authorization is now.
// Since F12-S4I3 the gate is granted only by a negotiated protocol 2 run
// instruction of the current runtime (monitoring_run_linux.go), together
// with the executor's apply.

const (
	metricsSpoolDirName = "metrics-spool"
	metricsSpoolKind    = "host_metrics"

	// maxMetricsRecordBytes bounds one stored record: the largest valid
	// body (hostMetricsMaxBody) and its envelope (127 bytes) with margin.
	maxMetricsRecordBytes = hostMetricsMaxBody + 256

	// metricsAuthorizationTTL: an authorization not reconfirmed by the
	// runtime's declaration loop (every 10 s) within this time lapses.
	metricsAuthorizationTTL = 30 * time.Second

	// ipcBatchRefused is the broker's answer to a batch outside its
	// admission: since F12-S4I4 a batch that is neither heartbeat-only nor
	// valid host_metrics-only; before, every batch with a host_metrics
	// record (an older supervisor).
	ipcBatchRefused = "batch refused"
)

// defaultMetricsSpoolLimits are provisional engineering defaults (S4D §3.7;
// D2: numeric limits are engineering settings subject to testing): 7 000
// records, 48 MiB, 7 days.
var defaultMetricsSpoolLimits = spoolLimits{records: 7000, bytes: 48 << 20, maxAge: 7 * 24 * time.Hour}

// metricsHold is how long metrics sending pauses after an answer that
// concerns only a metrics batch. A variable only so that tests can change it.
var metricsHold = 15 * time.Minute

func metricsSpoolKindWith(limits spoolLimits) spoolKind {
	return spoolKind{dir: metricsSpoolDirName, metaKind: metricsSpoolKind, limits: limits, record: checkStoredMetricsRecord}
}

// checkStoredMetricsRecord is the metrics queue's record check: a
// host_metrics schema 1 record with a valid body.
func checkStoredMetricsRecord(typ string, schema json.Number, body json.RawMessage) error {
	if typ != "host_metrics" || schema.String() != "1" {
		return errors.New("not a host_metrics schema 1 record")
	}
	if reason := validateHostMetricsBody(body); reason != "" {
		return fmt.Errorf("host_metrics body refused (%s)", reason)
	}
	return nil
}

// metricsRecordFacts are what the queue reads from a record to enqueue.
type metricsRecordFacts struct {
	id         string
	occurredMs int64
	itemID     string
	configSeq  int64
}

// checkMetricsRecord checks a record before it is enqueued: at most
// maxMetricsRecordBytes of canonical JSON with exactly the envelope members,
// a UUID v4 id, a record time and a host_metrics schema 1 body accepted by
// validateHostMetricsBody.
func checkMetricsRecord(record []byte) (metricsRecordFacts, error) {
	fail := func(what string) (metricsRecordFacts, error) {
		return metricsRecordFacts{}, errors.New("host metrics record: " + what)
	}
	if len(record) > maxMetricsRecordBytes {
		return fail("too large")
	}
	canonical, err := canonicalJSON(record)
	if err != nil || !bytes.Equal(canonical, record) {
		return fail("not canonical")
	}
	var members map[string]json.RawMessage
	if checkDuplicateKeys(record) != nil || json.Unmarshal(record, &members) != nil || len(members) != len(hmRecordMembers) {
		return fail("envelope members")
	}
	for _, name := range hmRecordMembers {
		if v, ok := members[name]; !ok || string(v) == "null" {
			return fail("envelope members")
		}
	}
	var r struct {
		ID         string          `json:"id"`
		Type       string          `json:"type"`
		Schema     json.Number     `json:"schema"`
		OccurredAt string          `json:"occurred_at"`
		Body       json.RawMessage `json:"body"`
	}
	dec := json.NewDecoder(bytes.NewReader(record))
	dec.UseNumber()
	if dec.Decode(&r) != nil || !uuidV4.MatchString(r.ID) {
		return fail("id")
	}
	at, err := parseRecordTime(r.OccurredAt)
	if err != nil {
		return fail("occurred_at")
	}
	if err := checkStoredMetricsRecord(r.Type, r.Schema, r.Body); err != nil {
		return fail(err.Error())
	}
	var key struct {
		ItemID    string `json:"item_id"`
		ConfigSeq int64  `json:"config_seq"`
	}
	if json.Unmarshal(r.Body, &key) != nil {
		return fail("key")
	}
	return metricsRecordFacts{id: r.ID, occurredMs: at.UnixMilli(), itemID: key.ItemID, configSeq: key.ConfigSeq}, nil
}

// ---------------------------------------------------------------------------
// D7 gate

// metricsAuthorization is one authorization to sample and enqueue: the item
// and configuration version of a trusted running instruction, and the
// revision of that instruction.
type metricsAuthorization struct {
	Revision  string
	ItemID    string
	ConfigSeq int64
}

// metricsTicket is the authorization a sample was started under: captured
// by begin when sampling starts and presented at enqueue. It is valid only
// while the gate is still in the same grant generation.
type metricsTicket struct {
	auth       metricsAuthorization
	generation uint64
}

// metricsGate holds the runtime's current authorization (none at start).
// Its methods are safe on a nil gate, which never authorizes.
//
// Generations. Every grant that is not a continuous renewal starts a new
// generation: a first grant, a grant after a revocation or after the
// authorization lapsed (even with the same revision, item and version), and a
// grant of a different authorization. A revocation or a lapse ends the
// generation. Only a reconfirmation of the identical authorization while it
// is still current keeps it. A ticket admits a record only in its own
// generation, so a sample taken before a revocation can never be stored
// under a later grant.
//
// Serialization with revocation. admit is the commit point: it holds mu,
// which revoke and grant also take, for the check only, and never across
// disk I/O. A revocation that takes mu before an admission refuses it; an
// admission that took mu first was authorized at its commit point and is
// ordered before the revocation, and its durable write then completes
// outside the gate lock (bounded by the queue's own write). revoke and grant
// therefore never wait for the disk.
type metricsGate struct {
	mono func() time.Duration

	mu         sync.Mutex // leaf
	auth       *metricsAuthorization
	at         time.Duration // monotonic time of the last grant or renewal
	generation uint64        // incremented when a grant starts or ends
	reason     string        // why there is no authorization
}

func newMetricsGate(mono func() time.Duration) *metricsGate {
	return &metricsGate{mono: mono, reason: "no running instruction"}
}

// grant sets or reconfirms an authorization. Only a trusted running
// instruction of the current runtime may grant one (F12-S4I3: the
// executor's authorize, for a protocol 2 run instruction).
func (g *metricsGate) grant(a metricsAuthorization) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.validLocked() || *g.auth != a {
		g.generation++
	}
	g.auth, g.at, g.reason = &a, g.mono(), ""
}

// revoke ends the authorization and its generation at once.
func (g *metricsGate) revoke(reason string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.auth != nil {
		g.generation++
	}
	g.auth, g.reason = nil, reason
}

// validLocked reports whether the authorization is still current and ends
// it (and its generation) if it has lapsed.
func (g *metricsGate) validLocked() bool {
	if g.auth == nil {
		return false
	}
	if now := g.mono(); now < g.at || now-g.at > metricsAuthorizationTTL {
		g.auth, g.reason = nil, "authorization not reconfirmed"
		g.generation++
		return false
	}
	return true
}

// current returns the authorization if it is still valid now.
func (g *metricsGate) current() (metricsAuthorization, bool) {
	t, ok := g.begin()
	return t.auth, ok
}

// begin captures the current authorization for a sample that starts now.
func (g *metricsGate) begin() (metricsTicket, bool) {
	if g == nil {
		return metricsTicket{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.validLocked() {
		return metricsTicket{}, false
	}
	return metricsTicket{auth: *g.auth, generation: g.generation}, true
}

// admit reports whether a record of item and configuration version sampled
// under ticket t may be committed now: t is still the current generation,
// not lapsed, and the record belongs to t's item and version.
func (g *metricsGate) admit(t metricsTicket, itemID string, configSeq int64) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.validLocked() && g.generation == t.generation && *g.auth == t.auth &&
		t.auth.ItemID == itemID && t.auth.ConfigSeq == configSeq
}

// eligible reports whether a sample of item and configuration version
// started now would be admitted now.
func (g *metricsGate) eligible(itemID string, configSeq int64) bool {
	t, ok := g.begin()
	return ok && g.admit(t, itemID, configSeq)
}

// ---------------------------------------------------------------------------
// Queue

var (
	errMetricsNotEligible = errors.New("metrics queue: not eligible (no current authorization for this item and configuration version)")
	errMetricsUnavailable = errors.New("metrics queue unavailable")
)

// metricsQueue is the durable metrics queue of one enrolled instance. The
// producer (enqueue) and the sender may run in different goroutines; mu
// serializes every spool operation.
type metricsQueue struct {
	stateDir string
	st       clientState
	gate     *metricsGate
	kind     spoolKind
	logf     func(format string, args ...any)

	mu          sync.Mutex
	sp          *spool // nil: no queue on disk yet
	broken      error  // non-nil: unusable in this process, files kept as found
	notEligible uint64 // process-local refusal counters
	invalid     uint64
}

// openMetricsQueue opens an existing queue without creating anything. A
// queue that cannot be used is reported once and left as found.
func openMetricsQueue(stateDir string, st *clientState, gate *metricsGate, limits spoolLimits, logf func(string, ...any)) *metricsQueue {
	q := &metricsQueue{stateDir: stateDir, st: *st, gate: gate, kind: metricsSpoolKindWith(limits), logf: logf}
	if _, err := os.Lstat(filepath.Join(stateDir, metricsSpoolDirName)); err == nil {
		q.sp, q.broken = openSpoolOf(stateDir, &q.st, false, q.kind)
	} else if !os.IsNotExist(err) {
		q.broken = err
	}
	if q.broken != nil {
		q.logf("metrics queue unusable, left as found; heartbeats continue: %v", q.broken)
	} else if q.sp != nil && q.sp.cleaned > 0 {
		q.logf("metrics queue: removed %d unfinished temporary file(s) left by an interrupted write", q.sp.cleaned)
	}
	return q
}

// enqueue stores one assembled record durably if it is valid and its
// sample's ticket (captured by metricsGate.begin when sampling started) is
// still admitted at this moment (D7 commit point, metricsGate.admit).
// Overflow drops the oldest metrics records with the queue's own counters.
// Nothing is written or dropped for a refused record.
func (q *metricsQueue) enqueue(nowMs int64, ticket metricsTicket, record []byte) (spoolEntry, error) {
	return q.enqueueGuarded(nowMs, ticket, record, nil)
}

// enqueueGuarded is enqueue with the producer's own commit condition: guard,
// when set, receives the gate's admission check and runs it together with
// its own (for the executor: the sample's generation is still current),
// holding its lock across both so that a retirement is ordered entirely
// before or after the commit point. guard must not do I/O; a refusal is
// counted and reported as not eligible.
func (q *metricsQueue) enqueueGuarded(nowMs int64, ticket metricsTicket, record []byte, guard func(admit func() bool) bool) (spoolEntry, error) {
	facts, err := checkMetricsRecord(record)
	q.mu.Lock()
	defer q.mu.Unlock()
	if err != nil {
		q.invalid++
		return spoolEntry{}, err
	}
	if q.broken != nil {
		return spoolEntry{}, fmt.Errorf("%w: %v", errMetricsUnavailable, q.broken)
	}
	if q.sp != nil {
		if _, dup := q.sp.find(facts.id); dup {
			q.invalid++
			return spoolEntry{}, errors.New("host metrics record: id already queued")
		}
	}
	if guard == nil {
		guard = func(admit func() bool) bool { return admit() }
	}
	if !guard(func() bool { return q.gate.admit(ticket, facts.itemID, facts.configSeq) }) {
		q.notEligible++
		return spoolEntry{}, errMetricsNotEligible
	}
	// Admitted: from here on only this record's own durable write and the
	// drops it needs (spool.add) happen, under q.mu but not the gate lock.
	if q.sp == nil {
		sp, err := openSpoolOf(q.stateDir, &q.st, true, q.kind)
		if err != nil {
			return spoolEntry{}, q.fail(err)
		}
		q.sp = sp
	}
	e, err := q.sp.add(nowMs, false, func(uint64, spoolStats) (string, int64, []byte, error) {
		return facts.id, facts.occurredMs, record, nil
	})
	if err != nil {
		return spoolEntry{}, q.fail(err)
	}
	return e, nil
}

// fail makes the queue unusable for the rest of the process after an error
// while it was changing files or counters: the in-memory state may no longer
// match the disk (a meta.json or record written or not), so it is discarded
// and never used again. The next process reopens the queue from the disk,
// where interrupted drops are completed and leftovers removed. Heartbeats
// are not affected. Called with q.mu held.
func (q *metricsQueue) fail(err error) error {
	q.sp, q.broken = nil, fmt.Errorf("persisting failed, state kept for the next start: %w", err)
	q.logf("metrics queue unusable for this process; heartbeats continue: %v", err)
	return fmt.Errorf("%w: %v", errMetricsUnavailable, q.broken)
}

// metricsBatch is one planned batch with its stored bytes, read under the
// queue lock so that a concurrent drop cannot make a planned file vanish.
type metricsBatch struct {
	ids     []string
	records [][]byte
}

// next expires old records and returns the oldest batch (local sequence
// order, at most maxRecords records and maxBatchBytes), or none.
func (q *metricsQueue) next(nowMs int64, maxRecords int) (metricsBatch, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.sp == nil || q.broken != nil {
		return metricsBatch{}, nil
	}
	if err := q.sp.expire(nowMs); err != nil {
		return metricsBatch{}, q.fail(err)
	}
	batches := q.sp.plan("", maxRecords)
	if len(batches) == 0 {
		return metricsBatch{}, nil
	}
	var b metricsBatch
	for _, e := range batches[0] {
		data, err := q.sp.readRecord(e)
		if err != nil {
			return metricsBatch{}, err
		}
		b.ids, b.records = append(b.ids, e.id), append(b.records, data)
	}
	return b, nil
}

// settle applies final per-record results; ids no longer queued are ignored.
func (q *metricsQueue) settle(final, rejected []string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.sp == nil || q.broken != nil {
		return nil
	}
	if err := q.sp.removeFinal(final); err != nil {
		return q.fail(err)
	}
	if err := q.sp.dropRejected(rejected); err != nil {
		return q.fail(err)
	}
	return nil
}

// metricsQueueStatus is the queue's local status (L3: loss counters are
// local only; the heartbeat "spool" member does not include them).
type metricsQueueStatus struct {
	Present     bool       `json:"present"`
	Unusable    string     `json:"unusable,omitempty"`
	Spool       spoolStats `json:"spool"`
	NotEligible uint64     `json:"refused_not_eligible"`
	Invalid     uint64     `json:"refused_invalid"`
}

func (q *metricsQueue) status() metricsQueueStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := metricsQueueStatus{Present: q.sp != nil, NotEligible: q.notEligible, Invalid: q.invalid}
	if q.broken != nil {
		s.Unusable = q.broken.Error()
	}
	if q.sp != nil {
		s.Spool = q.sp.stats()
	}
	return s
}

// ---------------------------------------------------------------------------
// Fair sending

// telemetryScheduler shares the telemetry channel of one sender between its
// heartbeat spool and a metrics queue (nil: heartbeats only, exactly like
// sendAll apart from pacing).
type telemetryScheduler struct {
	s    *sender
	q    *metricsQueue
	pace time.Duration // minimum time from the end of one batch request to the start of the next

	lastDone      time.Duration
	sent          bool
	metricsTurn   bool // the next backlog turn belongs to metrics
	heartbeatMax  int
	metricsMax    int
	metricsHeld   time.Duration // metrics are not sent before this monotonic time
	metricsHeldBy string
}

func newTelemetryScheduler(s *sender, q *metricsQueue, pace time.Duration) *telemetryScheduler {
	// A clock_skew resend is a request of its own on the paced channel.
	s.resendPace = pace
	return &telemetryScheduler{s: s, q: q, pace: pace, heartbeatMax: maxBatchRecords, metricsMax: maxBatchRecords}
}

// holdMetrics pauses metrics sending only; the records stay queued.
func (t *telemetryScheduler) holdMetrics(why string) {
	t.metricsHeld, t.metricsHeldBy = t.s.mono()+metricsHold, why
	t.s.logf("metrics queue: sending held for %s (%s); %d record(s) kept; heartbeats continue", metricsHold, why, t.q.status().Spool.PendingRecords)
}

// paceWait waits until pace has passed since the previous batch request.
func (t *telemetryScheduler) paceWait(ctx context.Context) error {
	if !t.sent || t.pace <= 0 {
		return nil
	}
	if d := t.lastDone + t.pace - t.s.mono(); d > 0 {
		return t.s.sleep(ctx, d)
	}
	return ctx.Err()
}

func (t *telemetryScheduler) done() {
	t.sent, t.lastDone = true, t.s.mono()
}

// round sends until the heartbeat spool is empty and the metrics queue is
// empty or held, or until an answer stops the attempt (returned; the caller
// applies it to both classes). It also returns (classFinal, work may remain)
// once the monotonic time reaches yieldAt (0: never), so that the caller can
// create the heartbeat then due: a long backlog never postpones heartbeat
// creation by more than the batch in progress.
func (t *telemetryScheduler) round(ctx context.Context, yieldAt time.Duration) (answer, error) {
	for {
		if yieldAt > 0 && t.s.mono() >= yieldAt {
			return answer{class: classFinal}, nil
		}
		nowMs := t.s.clock.read().correctedMs
		if err := t.s.spool.expire(nowMs); err != nil {
			return answer{}, err
		}
		hb := t.s.spool.plan(t.s.fresh, t.heartbeatMax)
		var mb metricsBatch
		if t.q != nil && t.s.mono() >= t.metricsHeld {
			var err error
			if mb, err = t.q.next(nowMs, t.metricsMax); err != nil {
				t.holdMetrics("queue error: " + err.Error())
				mb = metricsBatch{}
			}
		}
		metrics := len(mb.ids) > 0
		if len(hb) == 0 && !metrics {
			return answer{class: classFinal}, nil
		}
		fresh := len(hb) > 0 && t.s.fresh != "" && hb[0][0].id == t.s.fresh
		if err := t.paceWait(ctx); err != nil {
			return answer{class: classUnknown, detail: err.Error()}, err
		}
		if len(hb) > 0 && (fresh || !metrics || !t.metricsTurn) {
			a, err := t.s.sendBatch(ctx, hb[0])
			t.done()
			if err != nil {
				return a, err
			}
			switch {
			case a.class == classFinal:
				t.metricsTurn = true
				continue
			case a.class == classTooLarge && len(hb[0]) > 1:
				t.heartbeatMax = max(1, len(hb[0])/2)
				t.s.logf("payload too large: sending at most %d heartbeat record(s) per batch", t.heartbeatMax)
				continue
			case a.class == classTooLarge:
				a.class, a.detail = classRefused, "a single record is too large for the intake"
			}
			return a, nil
		}

		var settleErr error
		a, err := t.s.sendRecords(ctx, mb.ids, mb.records, func(final, rejected []string) error {
			settleErr = t.q.settle(final, rejected)
			return nil
		})
		t.done()
		t.metricsTurn = false
		if err != nil {
			return a, err
		}
		if settleErr != nil {
			t.holdMetrics("queue error: " + settleErr.Error())
		}
		switch {
		case a.class == classFinal:
			continue
		case a.class == classTooLarge && len(mb.ids) > 1:
			t.metricsMax = max(1, len(mb.ids)/2)
			t.s.logf("payload too large: sending at most %d metrics record(s) per batch", t.metricsMax)
			continue
		case a.class == classTooLarge:
			t.holdMetrics("a single metrics record is too large for the intake")
			continue
		case a.class == classRefused:
			t.holdMetrics(fmt.Sprintf("metrics batch refused: %s%s %s", statusText(a), a.code, a.detail))
			continue
		case a.class == classUnknown && a.status == 0 && a.detail == ipcBatchRefused:
			t.holdMetrics("the broker did not admit the metrics batch")
			continue
		}
		return a, nil
	}
}
