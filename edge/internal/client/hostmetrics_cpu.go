package client

import (
	"bufio"
	"encoding/json"
	"io"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"time"
)

// CPU collector for the host_metrics `cpu` section
// (docs/host-metrics-collectors.md). It reads the aggregate "cpu" line of
// /proc/stat (USER_HZ ticks since boot, summed by the kernel over all
// possible CPUs) and the "cpuN" lines (one per online CPU), and reports
// tick deltas over a monotonic window:
//
//	total  = Δ(user + nice + system + idle + iowait + irq + softirq + steal)
//	busy   = total − Δidle − Δiowait
//	iowait = Δiowait, steal = Δsteal
//
// guest and guest_nice are excluded because the kernel already adds guest
// time to user and nice (kernel/sched/cputime.c account_guest_time).
// No percentage is computed or sent.

const (
	hmStatColumns    = 10   // user … guest_nice, every kernel since 2.6.33
	hmStatMaxLine    = 512  // bytes per cpu line, newline included
	hmStatMaxCPUs    = 8192 // the wire bound of logical_cpus
	hmStatMaxCPUID   = 99999
	hmCPUIdle        = 3
	hmCPUIowait      = 4
	hmCPUSteal       = 7
	hmCPUTotalFields = 8 // user … steal
)

// hmStatSample is one parsed /proc/stat read.
type hmStatSample struct {
	times [hmStatColumns]uint64 // aggregate cpu line
	cpus  []int                 // online CPU ids, ascending
}

// hmReadStat reads /proc/stat through one open and read (captured contents,
// not an atomic snapshot): the aggregate line, then the cpuN lines, which
// must be followed by the "intr " line (so a cut-off list is never taken as
// fewer CPUs). The long intr line is never read.
func hmReadStat(open hmOpenFunc) (hmStatSample, error) {
	f, err := open(hmProcStat)
	if err != nil {
		return hmStatSample{}, err
	}
	defer f.Close()
	return hmParseStat(f)
}

func hmParseStat(r io.Reader) (hmStatSample, error) {
	br := bufio.NewReaderSize(r, hmStatMaxLine)
	var s hmStatSample
	line, err := hmReadLine(br)
	if err == io.EOF {
		return s, hmMalformed
	}
	if err != nil {
		return s, err
	}
	rest, ok := strings.CutPrefix(line, "cpu  ")
	if !ok {
		return s, hmMalformed
	}
	if s.times, err = hmStatValues(rest); err != nil {
		return s, err
	}
	seen := map[int]bool{}
	for {
		head, err := br.Peek(5)
		if err != nil && err != io.EOF {
			return s, err
		}
		if string(head) == "intr " {
			break
		}
		if !strings.HasPrefix(string(head), "cpu") {
			return s, hmMalformed
		}
		if len(s.cpus) == hmStatMaxCPUs {
			return s, hmSourceError("too_many_cpus")
		}
		line, err := hmReadLine(br)
		if err != nil {
			if err == io.EOF {
				err = hmMalformed
			}
			return s, err
		}
		id, values, ok := strings.Cut(line[3:], " ")
		if !ok {
			return s, hmMalformed
		}
		n, err := hmDecimal(id)
		if err != nil || n > hmStatMaxCPUID {
			return s, hmMalformed
		}
		if _, err := hmStatValues(values); err != nil {
			return s, err
		}
		if seen[int(n)] {
			return s, hmSourceError("duplicate_cpu")
		}
		seen[int(n)] = true
		s.cpus = append(s.cpus, int(n))
	}
	if len(s.cpus) == 0 {
		return s, hmMalformed
	}
	slices.Sort(s.cpus)
	return s, nil
}

// hmStatValues parses exactly hmStatColumns single-space separated values.
func hmStatValues(s string) ([hmStatColumns]uint64, error) {
	var v [hmStatColumns]uint64
	fields := strings.Split(s, " ")
	if len(fields) != hmStatColumns {
		return v, hmMalformed
	}
	for i, f := range fields {
		n, err := hmDecimal(f)
		if err != nil {
			return v, err
		}
		v[i] = n
	}
	return v, nil
}

// hmCPUSection is the wire `cpu` section. Values are marshalled only for
// status "ok" and reason only for "unavailable".
type hmCPUSection struct {
	Status      string
	Reason      string
	IntervalS   int
	WindowMs    int64
	TotalTicks  int64
	BusyTicks   int64
	IowaitTicks int64
	StealTicks  int64
	LogicalCPUs int
}

func (s hmCPUSection) MarshalJSON() ([]byte, error) {
	switch s.Status {
	case "ok":
		return json.Marshal(struct {
			Status      string `json:"status"`
			IntervalS   int    `json:"interval_s"`
			WindowMs    int64  `json:"window_ms"`
			TotalTicks  int64  `json:"total_ticks"`
			BusyTicks   int64  `json:"busy_ticks"`
			IowaitTicks int64  `json:"iowait_ticks"`
			StealTicks  int64  `json:"steal_ticks"`
			LogicalCPUs int    `json:"logical_cpus"`
		}{s.Status, s.IntervalS, s.WindowMs, s.TotalTicks, s.BusyTicks, s.IowaitTicks, s.StealTicks, s.LogicalCPUs})
	case "unavailable":
		return json.Marshal(struct {
			Status    string `json:"status"`
			IntervalS int    `json:"interval_s"`
			Reason    string `json:"reason"`
		}{s.Status, s.IntervalS, s.Reason})
	}
	return json.Marshal(struct {
		Status    string `json:"status"`
		IntervalS int    `json:"interval_s"`
	}{s.Status, s.IntervalS})
}

// hostCPUCollector keeps one baseline (the previous valid read, its
// monotonic time and sample key). Sample and Reset are safe for concurrent
// use; calls are serialized and each does one bounded read, without
// goroutines.
type hostCPUCollector struct {
	mu   sync.Mutex
	open hmOpenFunc
	mono func() time.Duration
	base *hmCPUBaseline
}

type hmCPUBaseline struct {
	key    hostMetricsSampleKey
	at     time.Duration
	sample hmStatSample
}

// newHostCPUCollector returns a collector without a baseline. A nil open
// reads the real /proc; a nil mono uses the process monotonic clock (never
// wall-clock time).
func newHostCPUCollector(open hmOpenFunc, mono func() time.Duration) *hostCPUCollector {
	if open == nil {
		open = hmOpenProc
	}
	if mono == nil {
		start := time.Now()
		mono = func() time.Duration { return time.Since(start) }
	}
	return &hostCPUCollector{open: open, mono: mono}
}

// Reset drops the baseline; the next sample is warming_up. Call it when
// collection stops or restarts.
func (c *hostCPUCollector) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.base = nil
}

// Sample reads /proc/stat once and returns the section for key. The error
// is only for an invalid key (no read happens). Outcomes, in order:
//
//   - read, parse or bound failure: unavailable + reason, baseline dropped;
//   - no baseline or a different key: warming_up;
//   - online CPU set changed: cpu_set_changed;
//   - any of the ten counters decreased: counter_reset;
//   - window shorter than 1 ms or longer than 2³¹−1 ms: unavailable
//     invalid_window;
//   - Δtotal = 0: counter_reset;
//   - Δtotal above 2⁵³−1: unavailable value_out_of_range;
//   - otherwise ok.
//
// Every outcome after a successful read makes this read the new baseline.
func (c *hostCPUCollector) Sample(key hostMetricsSampleKey) (hmCPUSection, error) {
	if err := key.check(); err != nil {
		return hmCPUSection{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, err := hmReadStat(c.open)
	at := c.mono()
	if err != nil {
		c.base = nil
		return hmCPUSection{Status: "unavailable", Reason: hmReadReason(err), IntervalS: key.IntervalS}, nil
	}
	prev := c.base
	c.base = &hmCPUBaseline{key: key, at: at, sample: cur}
	section := func(status string) hmCPUSection {
		return hmCPUSection{Status: status, IntervalS: key.IntervalS}
	}
	unavailable := func(reason string) hmCPUSection {
		return hmCPUSection{Status: "unavailable", Reason: reason, IntervalS: key.IntervalS}
	}
	if prev == nil || prev.key != key {
		return section("warming_up"), nil
	}
	if !slices.Equal(prev.sample.cpus, cur.cpus) {
		return section("cpu_set_changed"), nil
	}
	var delta [hmStatColumns]uint64
	for i := range delta {
		if cur.times[i] < prev.sample.times[i] {
			return section("counter_reset"), nil
		}
		delta[i] = cur.times[i] - prev.sample.times[i]
	}
	elapsed := at - prev.at
	if elapsed < time.Millisecond || elapsed > maxClockMs*time.Millisecond {
		return unavailable("invalid_window"), nil
	}
	var total, carry uint64
	for _, d := range delta[:hmCPUTotalFields] {
		total, carry = bits.Add64(total, d, 0)
		if carry != 0 {
			return unavailable(string(hmOutOfRange)), nil
		}
	}
	if total == 0 {
		return section("counter_reset"), nil
	}
	if total > maxInt53 {
		return unavailable(string(hmOutOfRange)), nil
	}
	// idle, iowait and steal are parts of total, so these cannot underflow;
	// checked anyway so a contradiction is never sent.
	idle, iowait, steal := delta[hmCPUIdle], delta[hmCPUIowait], delta[hmCPUSteal]
	if idle+iowait > total || steal > total-idle-iowait {
		return unavailable(string(hmInconsistent)), nil
	}
	return hmCPUSection{
		Status:      "ok",
		IntervalS:   key.IntervalS,
		WindowMs:    elapsed.Milliseconds(),
		TotalTicks:  int64(total),
		BusyTicks:   int64(total - idle - iowait),
		IowaitTicks: int64(iowait),
		StealTicks:  int64(steal),
		LogicalCPUs: len(cur.cpus),
	}, nil
}
