//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Linux host metrics collector executor (F12-S4I2; design F12-S4D §3.2-3.5,
// owner decision D7). It turns an already authorized run instruction into
// host_metrics records in the S4I1 metrics queue.
//
// Inputs. The caller passes a trusted monitoring instruction
// (deriveMonitoringInstruction) and the authorization it has granted on the
// metrics gate for it. The executor never grants: timers, reports and
// renewals of the same content cannot create collection authority. It
// revokes the gate when it stops for a stop or decision_pending instruction,
// an invalid instruction or a grant that does not match the instruction.
//
// Schedules. A run instruction's sample plan (hostMetricsPlanFromInstruction)
// has at most two schedules: fast (cpu, memory+swap, disk_io:
// fast_interval_s) and capacity (volumes: capacity_interval_s). Each runs in
// its own goroutine on the monotonic clock, starting at an injectable phase
// in [0, interval), then every interval. A schedule is single-flight: the
// next tick waits for the current sample; ticks that passed meanwhile are
// skipped and counted, never caught up. A slow capacity sample (volume
// probes) therefore delays only the capacity schedule; the fast schedule,
// the heartbeat sender, the monitoring loop, revocation and shutdown never
// wait for it.
//
// Content and generations. The content is the plan with the item's
// exclusion lists. Applying the same content (a renewal, a new instruction
// identity or a new grant of it) keeps the schedules and the collector
// baselines; only the authorization the schedules require is updated. New
// content, a stop and shutdown end the current generation: its schedules
// are cancelled and a sample still running reads no further group and is
// discarded when it completes. A stop (with its revocation) and close are one
// step under the executor's lock, so an overlapping apply is ordered entirely
// before or after them; after close no generation starts again.
// A new generation gets fresh collectors (no CPU or disk I/O baseline, the
// equivalent of Reset without waiting for a sample of the old generation).
// Volume probes stay bounded by the process-wide prober.
//
// One sample. At a tick the schedule captures a gate ticket
// (metricsGate.begin) and skips the tick without any read unless the ticket
// is the authorization of its generation. It then reads the enabled groups
// (item parameters: exclude_disks, exclude_mounts; trusted context: the
// runtime's sandbox paths), reads the corrected clock after the reads,
// assembles the record with a fresh UUID v4 and enqueues it with the same
// ticket. The commit point is the gate's admission (metricsGate.admit)
// together with the check that the sample's generation is still current,
// under the executor's lock: a record sampled before a stop, a lapse, a
// regrant or a retirement without revocation (a plan with no enabled group)
// is refused there and nothing is written. Collector outcomes (warming_up,
// partial, unavailable, sandbox hidden ...) pass through unchanged; an
// assembly failure stores nothing.
//
// The executor never deletes, rewrites or drops queued records; committed
// backlog stays valid for delivery (S4I1). Since F12-S4I3 the managed runtime
// creates one executor (runRuntimeAt) and its monitoring loop starts it only
// for a negotiated protocol 2 run instruction (authorize,
// monitoring_run_linux.go).

// runtimeSandboxPaths are the paths the managed runtime unit
// (ProtectHome=yes) overmounts: volumes below them are reported
// sandbox_hidden, never measured as the sandbox's own cover.
var runtimeSandboxPaths = []string{"/home", "/root", "/run/user"}

// hmCollectorSet is one generation's collectors.
type hmCollectorSet struct {
	cpu    *hostCPUCollector
	memory *hostMemoryCollector
	disk   *hostDiskIOCollector
	volume *hostVolumeCollector
}

// hmRealCollectors reads the real /proc and /sys with the process
// monotonic clock and the process-wide volume prober.
func hmRealCollectors() hmCollectorSet {
	return hmCollectorSet{
		cpu: newHostCPUCollector(nil, nil), memory: newHostMemoryCollector(nil),
		disk: newHostDiskIOCollector(nil, nil, nil), volume: newHostVolumeCollector(nil, nil),
	}
}

// hmExecutorEnv is the executor's injectable environment.
type hmExecutorEnv struct {
	mono       func() time.Duration                       // monotonic clock of the schedules
	sleep      func(context.Context, time.Duration) error // returns early with ctx's error
	clock      func() clockReading                        // corrected clock (heartbeat clock state)
	newID      func() (string, error)                     // record id, UUID v4
	phase      func(interval time.Duration) time.Duration // first tick offset in [0, interval)
	collectors func() hmCollectorSet                      // fresh collectors of a generation
	sandbox    []string                                   // trusted sandbox paths of the volumes group
	logf       func(format string, args ...any)
}

// hmExecutorStats are process-local counters.
type hmExecutorStats struct {
	Generations   uint64 `json:"generations"`    // generations started
	Samples       uint64 `json:"samples"`        // samples that read collectors
	Enqueued      uint64 `json:"enqueued"`       // records committed to the queue
	Overruns      uint64 `json:"overruns"`       // ticks skipped because the previous sample was still running
	NotAuthorized uint64 `json:"not_authorized"` // ticks skipped without a read: no matching authorization
	Stale         uint64 `json:"stale"`          // completed samples discarded: generation ended or gate refused
	Failed        uint64 `json:"failed"`         // samples that produced no record (collector or assembly error)
	QueueErrors   uint64 `json:"queue_errors"`   // records refused by the queue for another reason
}

// hmExecutorStatus is the executor's local status.
type hmExecutorStatus struct {
	Running  bool                  `json:"running"`
	Reason   string                `json:"reason,omitempty"` // why nothing runs
	Fast     *hostMetricsSampleKey `json:"fast,omitempty"`
	Capacity *hostMetricsSampleKey `json:"capacity,omitempty"`
	Stats    hmExecutorStats       `json:"stats"`
}

// hmExecContent is what a generation samples.
type hmExecContent struct {
	plan          hostMetricsSamplePlan
	excludeDisks  []string
	excludeMounts []string
}

func (c hmExecContent) equal(o hmExecContent) bool {
	key := func(a, b *hostMetricsSampleKey) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	p, q := c.plan, o.plan
	return p.ConfigSeq == q.ConfigSeq && p.ConfigSHA256 == q.ConfigSHA256 && p.ItemID == q.ItemID &&
		key(p.Fast, q.Fast) && p.FastGroups == q.FastGroups && key(p.Capacity, q.Capacity) && p.CapacityGroups == q.CapacityGroups &&
		slices.Equal(c.excludeDisks, o.excludeDisks) && slices.Equal(c.excludeMounts, o.excludeMounts)
}

// hmExecRun is one generation. auth is guarded by the executor's mu.
type hmExecRun struct {
	content    hmExecContent
	auth       metricsAuthorization
	cancel     context.CancelFunc
	collectors hmCollectorSet
}

// hostMetricsExecutor owns the schedules and collector baselines of one
// runtime. Its methods are safe for concurrent use. mu is never held across
// a collector read, a clock read or queue I/O. Lock order: the queue's lock
// (commit point), then mu, then the gate's leaf lock.
type hostMetricsExecutor struct {
	env   hmExecutorEnv
	gate  *metricsGate
	queue *metricsQueue

	mu     sync.Mutex
	run    *hmExecRun // nil: nothing runs
	reason string
	closed bool
	stats  hmExecutorStats

	wg sync.WaitGroup // schedule goroutines (tests wait for them)
}

var errHostMetricsExecutor = errors.New("host metrics executor")

// newHostMetricsExecutor returns a stopped executor. Missing environment
// members use the process clocks, crypto random phase, UUID v4, the real
// collectors and the runtime sandbox paths.
func newHostMetricsExecutor(env hmExecutorEnv, gate *metricsGate, queue *metricsQueue) *hostMetricsExecutor {
	if env.mono == nil {
		start := time.Now()
		env.mono = func() time.Duration { return time.Since(start) }
	}
	if env.sleep == nil {
		env.sleep = sleepContext
	}
	if env.clock == nil {
		env.clock = newClockState(time.Now, env.mono).read
	}
	if env.newID == nil {
		env.newID = newUUIDv4
	}
	if env.phase == nil {
		env.phase = func(d time.Duration) time.Duration { return time.Duration(cryptoRandom(int64(d))) }
	}
	if env.collectors == nil {
		env.collectors = hmRealCollectors
	}
	if env.sandbox == nil {
		env.sandbox = runtimeSandboxPaths
	}
	if env.logf == nil {
		env.logf = func(string, ...any) {}
	}
	return &hostMetricsExecutor{env: env, gate: gate, queue: queue, reason: "no instruction"}
}

// apply reconciles the executor with a trusted instruction and the
// authorization the caller granted for it (ignored unless the instruction
// is run). For new content the caller grants the new authorization before
// apply, so that the grant ends the previous generation at the gate. An
// error means the executor stopped and revoked the gate.
func (e *hostMetricsExecutor) apply(in monitoringInstruction, auth metricsAuthorization) error {
	return e.reconcile(in, auth, false)
}

// authorize is apply for the runtime's run-instruction caller (F12-S4I3): it
// grants auth on the gate inside the same critical section that reconciles
// the generation, so a grant, its apply and a stop or close are serialized
// with the executor's lifecycle. A closed executor, an invalid plan or a
// mismatched authorization grants nothing (the gate is revoked). A plan with
// no enabled group grants nothing either and revokes, since nothing samples.
func (e *hostMetricsExecutor) authorize(in monitoringInstruction, auth metricsAuthorization) error {
	if in.Action != monitoringActionRun {
		return fmt.Errorf("%w: authorize needs a run instruction", errHostMetricsExecutor)
	}
	return e.reconcile(in, auth, true)
}

func (e *hostMetricsExecutor) reconcile(in monitoringInstruction, auth metricsAuthorization, grant bool) error {
	if in.Action != monitoringActionRun {
		why := "stop " + in.Reason
		if in.Action != monitoringActionStop {
			why = in.Action + " " + in.Reason
		}
		e.stop(why, true)
		return nil
	}
	refuse := func(what string) error {
		e.stop("refused: "+what, true)
		return fmt.Errorf("%w: %s", errHostMetricsExecutor, what)
	}
	plan, ok, err := hostMetricsPlanFromInstruction(in)
	if err != nil || !ok {
		return refuse("run instruction without a valid sample plan")
	}
	if !uuidV4.MatchString(auth.Revision) || auth.ItemID != plan.ItemID || auth.ConfigSeq != plan.ConfigSeq {
		return refuse("authorization does not match the instruction")
	}
	content := hmExecContent{plan: plan}
	for _, it := range in.Config.Items {
		if it.Enabled && it.ID == plan.ItemID {
			content.excludeDisks = slices.Clone(it.Params.ExcludeDisks)
			content.excludeMounts = slices.Clone(it.Params.ExcludeMounts)
		}
	}
	if plan.Fast == nil && plan.Capacity == nil {
		e.stop("no enabled group", grant)
		return nil
	}

	e.mu.Lock()
	if e.closed {
		e.gate.revoke("host metrics executor: closed")
		e.mu.Unlock()
		return fmt.Errorf("%w: closed", errHostMetricsExecutor)
	}
	if grant {
		// Lock order e.mu, then the gate's leaf lock (as stopLocked).
		e.gate.grant(auth)
	}
	if r := e.run; r != nil && r.content.equal(content) {
		// Renewal or a new identity of the same content: same schedules and
		// baselines; ticks now require this authorization.
		r.auth = auth
		e.mu.Unlock()
		return nil
	} else if r != nil && r.auth == auth {
		// New content must come with a new authorization (granted before
		// apply), otherwise a sample of the old content could still be
		// admitted at the gate. Refused in the same step as the check.
		const what = "new content under the same authorization"
		e.stopLocked("refused: "+what, true)
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", errHostMetricsExecutor, what)
	}
	e.stopLocked("", false)
	ctx, cancel := context.WithCancel(context.Background())
	run := &hmExecRun{content: content, auth: auth, cancel: cancel, collectors: e.env.collectors()}
	e.run, e.reason = run, ""
	e.stats.Generations++
	if plan.Fast != nil {
		e.startLocked(ctx, run, hmShapeFast, *plan.Fast)
	}
	if plan.Capacity != nil {
		e.startLocked(ctx, run, hmShapeCapacity, *plan.Capacity)
	}
	e.mu.Unlock()
	return nil
}

// stop ends the current generation; revoke also ends the gate's
// authorization (an instruction that no longer authorizes sampling). The
// revocation and the retirement are one step under mu, so an apply or a
// commit (sample) is ordered entirely before or after it. stop never waits
// for a running sample: mu is not held across reads or queue I/O.
func (e *hostMetricsExecutor) stop(reason string, revoke bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopLocked(reason, revoke)
}

// stopLocked retires the current generation. Lock order: e.mu, then the
// gate's leaf lock (the gate never calls the executor).
func (e *hostMetricsExecutor) stopLocked(reason string, revoke bool) {
	if revoke {
		e.gate.revoke("host metrics executor: " + reason)
	}
	if e.run != nil {
		e.run.cancel()
		e.run = nil
	}
	if reason != "" {
		e.reason = reason
	}
}

// close stops for good (shutdown) in the same step as the retirement: no
// apply can start a generation after it. It never waits for a running
// sample, which reads nothing more and is discarded at its commit point.
func (e *hostMetricsExecutor) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	e.stopLocked("shutdown", true)
}

func (e *hostMetricsExecutor) status() hmExecutorStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := hmExecutorStatus{Running: e.run != nil, Stats: e.stats}
	if e.run == nil {
		s.Reason = e.reason
		return s
	}
	if k := e.run.content.plan.Fast; k != nil {
		c := *k
		s.Fast = &c
	}
	if k := e.run.content.plan.Capacity; k != nil {
		c := *k
		s.Capacity = &c
	}
	return s
}

func (e *hostMetricsExecutor) count(f func(*hmExecutorStats)) {
	e.mu.Lock()
	f(&e.stats)
	e.mu.Unlock()
}

// authFor returns the authorization run requires, or false when run is no
// longer the current generation.
func (e *hostMetricsExecutor) authFor(run *hmExecRun) (metricsAuthorization, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.run != run || e.closed {
		return metricsAuthorization{}, false
	}
	return run.auth, true
}

func (e *hostMetricsExecutor) startLocked(ctx context.Context, run *hmExecRun, shape string, key hostMetricsSampleKey) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.schedule(ctx, run, shape, key)
	}()
}

// schedule runs one single-flight schedule until ctx ends: first tick at the
// phase, then every interval on the monotonic clock; ticks missed while a
// sample ran are skipped and counted.
func (e *hostMetricsExecutor) schedule(ctx context.Context, run *hmExecRun, shape string, key hostMetricsSampleKey) {
	interval := time.Duration(key.IntervalS) * time.Second
	phase := e.env.phase(interval)
	if phase < 0 || phase >= interval {
		phase = 0
	}
	next := e.env.mono() + phase
	for {
		if e.env.sleep(ctx, next-e.env.mono()) != nil || ctx.Err() != nil {
			return
		}
		e.sample(run, shape, key)
		next += interval
		if now := e.env.mono(); now > next {
			missed := (now-next)/interval + 1
			next += missed * interval
			e.count(func(s *hmExecutorStats) { s.Overruns += uint64(missed) })
		}
	}
}

// sample takes one sample of run's shape and commits its record under the
// ticket captured before the reads.
func (e *hostMetricsExecutor) sample(run *hmExecRun, shape string, key hostMetricsSampleKey) {
	auth, current := e.authFor(run)
	if !current {
		return
	}
	ticket, ok := e.gate.begin()
	if !ok || ticket.auth != auth {
		e.count(func(s *hmExecutorStats) { s.NotAuthorized++ })
		return
	}
	e.count(func(s *hmExecutorStats) { s.Samples++ })
	in, err := e.read(run, shape, key)
	if errors.Is(err, errHMRetired) {
		e.count(func(s *hmExecutorStats) { s.Stale++ })
		return
	}
	if err != nil {
		e.count(func(s *hmExecutorStats) { s.Failed++ })
		e.env.logf("host metrics %s sample failed: %v", shape, err)
		return
	}
	in.Clock = e.env.clock() // after the sample's reads
	if in.ID, err = e.env.newID(); err != nil {
		e.count(func(s *hmExecutorStats) { s.Failed++ })
		e.env.logf("host metrics %s sample: record id: %v", shape, err)
		return
	}
	record, err := assembleHostMetricsRecord(in)
	if err != nil {
		e.count(func(s *hmExecutorStats) { s.Failed++ })
		e.env.logf("host metrics %s sample not stored: %v", shape, err)
		return
	}
	// Commit point: the gate's admission and this generation's check under
	// e.mu together, so that a retirement without revocation (a plan with no
	// enabled group) is ordered before or after the commit, never between.
	commit := func(admit func() bool) bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.run == run && !e.closed && admit()
	}
	switch _, err := e.queue.enqueueGuarded(in.Clock.correctedMs, ticket, record, commit); {
	case err == nil:
		e.count(func(s *hmExecutorStats) { s.Enqueued++ })
	case errors.Is(err, errMetricsNotEligible):
		e.count(func(s *hmExecutorStats) { s.Stale++ })
	default:
		e.count(func(s *hmExecutorStats) { s.QueueErrors++ })
		e.env.logf("host metrics %s record not queued: %v", shape, err)
	}
}

// errHMRetired: the sample's generation ended between two collector reads.
var errHMRetired = errors.New("generation ended during the sample")

// read collects the enabled groups of shape (record input without id and
// clock). A collector error is only for an invalid key or configuration.
// Before each group it checks that run is still current, so a sample whose
// generation ended (stop, new content, shutdown) reads nothing more.
func (e *hostMetricsExecutor) read(run *hmExecRun, shape string, key hostMetricsSampleKey) (hmRecordInput, error) {
	c, p := run.collectors, run.content
	in := hmRecordInput{Shape: shape, Key: key}
	retired := func() bool { _, ok := e.authFor(run); return !ok }
	if shape == hmShapeCapacity {
		in.Selected = p.plan.CapacityGroups
		v, err := c.volume.Sample(key, hmVolumeConfig{ExcludeMounts: p.excludeMounts, SandboxPaths: e.env.sandbox})
		if err != nil {
			return in, err
		}
		in.Volumes = &v
		return in, nil
	}
	g := p.plan.FastGroups
	in.Selected = g
	if g.CPU {
		s, err := c.cpu.Sample(key)
		if err != nil {
			return in, err
		}
		in.CPU = &s
	}
	if g.MemorySwap {
		if retired() {
			return in, errHMRetired
		}
		m, sw, err := c.memory.Sample(key)
		if err != nil {
			return in, err
		}
		in.Memory, in.Swap = &m, &sw
	}
	if g.DiskIO {
		if retired() {
			return in, errHMRetired
		}
		d, err := c.disk.Sample(key, p.excludeDisks)
		if err != nil {
			return in, err
		}
		in.DiskIO = &d
	}
	return in, nil
}
