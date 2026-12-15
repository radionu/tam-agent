package client

import (
	"sync"
	"time"
)

// Edge clock state of the heartbeat sender (F10 contract §3.5, C1).
//
// Until the first valid telemetry 200 of this process the clock is
// unsynchronised: corrected time = system time + a coarse offset (0, or
// learned from a clock_skew answer) and records carry uncertainty null.
// Each valid 200 is an NTP-style sample of the central clock taken on the
// monotonic clock: offset from the midpoint of the send/receive interval,
// uncertainty half the interval + 1 ms, growing by 500 ppm of elapsed
// monotonic time. Nothing is persisted: a restart is unsynchronised again.

const (
	// driftDivisor: 500 ppm of elapsed time = elapsed / 2000.
	driftDivisor = 2000
	maxClockMs   = 1<<31 - 1
)

type clockSample struct {
	serverMs int64         // central time at the midpoint
	mid      time.Duration // monotonic midpoint
	u0       int64         // uncertainty at the midpoint, ms
}

type clockState struct {
	mu     sync.Mutex
	wall   func() time.Time     // system clock (shifted by --skew)
	mono   func() time.Duration // monotonic time since process start
	coarse int64                // ms added to the system clock while unsynchronised
	sample *clockSample
}

func newClockState(wall func() time.Time, mono func() time.Duration) *clockState {
	return &clockState{wall: wall, mono: mono}
}

// clockReading is the clock state frozen into a record.
type clockReading struct {
	correctedMs int64
	offsetMs    int64
	uncertainty *int64 // nil = unsynchronised
}

// read returns corrected time, applied offset and current uncertainty.
func (c *clockState) read() clockReading {
	c.mu.Lock()
	defer c.mu.Unlock()
	wallMs := c.wall().UnixMilli()
	if c.sample == nil {
		return clockReading{correctedMs: wallMs + c.coarse, offsetMs: c.coarse}
	}
	now := c.mono()
	corrected := c.sample.serverMs + (now - c.sample.mid).Milliseconds()
	u := c.uncertaintyAt(now)
	offset := corrected - wallMs
	if u > maxClockMs || offset > maxClockMs || offset < -maxClockMs {
		// Not representable within the signed bounds (e.g. the system clock
		// jumped by weeks): report as unsynchronised rather than overflow.
		return clockReading{correctedMs: wallMs + c.coarse, offsetMs: c.coarse}
	}
	return clockReading{correctedMs: corrected, offsetMs: offset, uncertainty: &u}
}

func (c *clockState) synchronised() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sample != nil
}

func (c *clockState) uncertaintyAt(now time.Duration) int64 {
	elapsed := now - c.sample.mid
	if elapsed < 0 {
		elapsed = 0
	}
	return c.sample.u0 + ceilDiv(int64(elapsed), driftDivisor*int64(time.Millisecond))
}

// observe records a sample from a valid 200: send started at wall/mono
// sendWall/sendMono, the full answer was read at monotonic recvMono.
// Returns false when the sample is unusable (out of the signed bounds).
func (c *clockState) observe(serverMs int64, sendWall time.Time, sendMono, recvMono time.Duration) bool {
	rtt := recvMono - sendMono
	if rtt < 0 {
		return false
	}
	half := rtt / 2
	u0 := ceilDiv(int64(half), int64(time.Millisecond)) + 1
	offset := serverMs - sendWall.Add(half).UnixMilli()
	if u0 > maxClockMs || offset > maxClockMs || offset < -maxClockMs {
		return false
	}
	s := &clockSample{serverMs: serverMs, mid: sendMono + half, u0: u0}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sample == nil || u0 <= c.uncertaintyAt(c.mono()) {
		c.sample = s
	}
	return true
}

// learnCoarse sets the offset used while unsynchronised from a clock_skew
// answer (NiFi host time, not a sample of the central clock). An offset
// outside the signed bounds is not used.
func (c *clockState) learnCoarse(serverMs int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	offset := serverMs - c.wall().UnixMilli()
	if offset > maxClockMs || offset < -maxClockMs {
		return false
	}
	c.coarse = offset
	return true
}

func (c *clockState) coarseTimeMs() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall().UnixMilli() + c.coarse
}

func ceilDiv(a, b int64) int64 {
	if a <= 0 {
		return 0
	}
	return (a + b - 1) / b
}
