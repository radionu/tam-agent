package client

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math/bits"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Disk I/O collector for the host_metrics `disk_io` section
// (docs/host-metrics-collectors.md). It reads /proc/diskstats (cumulative
// per-device counters since the device was added) and reports, per selected
// whole disk, counter deltas over one monotonic window shared by every `ok`
// device:
//
//	reads  = Δ(reads completed)          writes      = Δ(writes completed)
//	io_ms  = Δ(milliseconds doing I/O)
//	read_bytes = Δ(sectors read) × 512   write_bytes = Δ(sectors written) × 512
//
// A diskstats sector is always 512 bytes (SECTOR_SHIFT 9), whatever the
// logical sector size of the hardware. The I/Os-in-progress gauge is not
// used. Selection: whole non-removable disks of the families sd, vd, xvd,
// nvmeXnY and mmcblkN listed both in /proc/diskstats and /sys/block, minus
// the configured exclude_disks. Partitions and stacked or pseudo devices
// (dm, md, loop, zram, ram, sr, hidden NVMe paths) never match.

const (
	hmProcDiskstats      = "/proc/diskstats"
	hmSysBlock           = "/sys/block"
	hmDiskstatsMaxLine   = 512  // bytes per line, newline included
	hmDiskstatsMaxLines  = 8192 // disks and partitions together
	hmSysBlockMaxEntries = 8192
	hmSysAttrMax         = 64 // bytes of one sysfs attribute (dev, removable)
	hmMaxExcludeDisks    = 32 // the configuration bound of exclude_disks
	hmMaxDiskMajor       = 4095
	hmMaxDiskMinor       = 1048575
)

// hmDiskstatsValues lists the accepted numbers of counters after the name:
// 11 (before 4.19), 15 (discard, 4.19+), 17 (flush, 5.5+). Any other count,
// for example a future column, makes the whole read malformed.
var hmDiskstatsValues = []int{11, 15, 17}

// Counter positions after the name (iostats fields 1 … 11).
const (
	hmDiskReads    = 0 // field 1, reads completed
	hmDiskSectorsR = 2 // field 3, sectors read
	hmDiskWrites   = 4 // field 5, writes completed
	hmDiskSectorsW = 6 // field 7, sectors written
	hmDiskIoMs     = 9 // field 10, ms doing I/O (field 9, in progress, is a gauge and unused)
)

// hmDiskCounters are the consumed cumulative counters, in this order.
var hmDiskCounters = [5]int{hmDiskReads, hmDiskSectorsR, hmDiskWrites, hmDiskSectorsW, hmDiskIoMs}

// hmDiskFamily matches whole-disk names of the supported families only.
var hmDiskFamily = regexp.MustCompile(`^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme(0|[1-9][0-9]*)n(0|[1-9][0-9]*)|mmcblk(0|[1-9][0-9]*))$`)

// hmListDirFunc lists the names in a directory, refusing more than max
// (hmTooLarge). Tests inject fixtures; the default reads the directory.
type hmListDirFunc func(path string, max int) ([]string, error)

func hmListDir(path string, max int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(max + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > max {
		return nil, hmTooLarge
	}
	return names, nil
}

// hmDiskRecord is one selected-family line of /proc/diskstats.
type hmDiskRecord struct {
	name         string
	major, minor uint64
	counters     [5]uint64 // in hmDiskCounters order
}

func (r hmDiskRecord) number() uint64 { return r.major<<20 | r.minor }

// hmDiskstats is one parsed /proc/diskstats read: the family lines by name
// (more than one for a repeated name) and how often each device number
// appears on any line.
type hmDiskstats struct {
	family  map[string][]hmDiskRecord
	numbers map[uint64]int
}

func hmReadDiskstats(open hmOpenFunc) (hmDiskstats, error) {
	f, err := open(hmProcDiskstats)
	if err != nil {
		return hmDiskstats{}, err
	}
	defer f.Close()
	return hmParseDiskstats(f)
}

// hmParseDiskstats checks every line: "%4d %7d name" then 11, 15 or 17
// single-space separated unsigned decimals, the same count on every line,
// printable ASCII only. Any violation refuses the whole read.
func hmParseDiskstats(r io.Reader) (hmDiskstats, error) {
	br := bufio.NewReaderSize(r, hmDiskstatsMaxLine)
	s := hmDiskstats{family: map[string][]hmDiskRecord{}, numbers: map[uint64]int{}}
	columns := 0
	for n := 0; ; n++ {
		line, err := hmReadLine(br)
		if err == io.EOF {
			return s, nil
		}
		if err != nil {
			return s, err
		}
		if n == hmDiskstatsMaxLines {
			return s, hmTooLarge
		}
		for i := 0; i < len(line); i++ {
			if line[i] < 0x20 || line[i] > 0x7e {
				return s, hmMalformed
			}
		}
		major, rest, ok := strings.Cut(strings.TrimLeft(line, " "), " ")
		if !ok {
			return s, hmMalformed
		}
		minor, rest, ok := strings.Cut(strings.TrimLeft(rest, " "), " ")
		if !ok {
			return s, hmMalformed
		}
		fields := strings.Split(rest, " ")
		values := len(fields) - 1
		if !slices.Contains(hmDiskstatsValues, values) || columns != 0 && values != columns || fields[0] == "" {
			return s, hmMalformed
		}
		columns = values
		rec := hmDiskRecord{name: fields[0]}
		if rec.major, err = hmDecimal(major); err != nil {
			return s, err
		}
		if rec.minor, err = hmDecimal(minor); err != nil {
			return s, err
		}
		if rec.major > hmMaxDiskMajor || rec.minor > hmMaxDiskMinor {
			return s, hmMalformed
		}
		var all [17]uint64
		for i, f := range fields[1:] {
			if all[i], err = hmDecimal(f); err != nil {
				return s, err
			}
		}
		for i, field := range hmDiskCounters {
			rec.counters[i] = all[field]
		}
		s.numbers[rec.number()]++
		if hmDiskFamily.MatchString(rec.name) {
			s.family[rec.name] = append(s.family[rec.name], rec)
		}
	}
}

// hmReadSysAttr reads one small sysfs attribute (at most hmSysAttrMax bytes).
func hmReadSysAttr(open hmOpenFunc, path string) (string, error) {
	f, err := open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, hmSysAttrMax+1))
	if err != nil {
		return "", err
	}
	if len(data) > hmSysAttrMax {
		return "", hmTooLarge
	}
	return string(data), nil
}

// hmSysReason maps a sysfs attribute error: a missing attribute of a name
// /sys/block listed a moment ago means the device changed.
func hmSysReason(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "inventory_changed"
	}
	return hmReadReason(err)
}

// hmDiskDevice is one wire device entry. Numbers are marshalled except for
// "ambiguous", values only for "ok".
type hmDiskDevice struct {
	Name       string
	Major      int64
	Minor      int64
	Status     string
	ReadBytes  int64
	WriteBytes int64
	Reads      int64
	Writes     int64
	IoMs       int64
}

func (d hmDiskDevice) MarshalJSON() ([]byte, error) {
	switch d.Status {
	case "ok":
		return json.Marshal(struct {
			Name       string `json:"name"`
			Major      int64  `json:"major"`
			Minor      int64  `json:"minor"`
			Status     string `json:"status"`
			ReadBytes  int64  `json:"read_bytes"`
			WriteBytes int64  `json:"write_bytes"`
			Reads      int64  `json:"reads"`
			Writes     int64  `json:"writes"`
			IoMs       int64  `json:"io_ms"`
		}{d.Name, d.Major, d.Minor, d.Status, d.ReadBytes, d.WriteBytes, d.Reads, d.Writes, d.IoMs})
	case "ambiguous":
		return json.Marshal(struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		}{d.Name, d.Status})
	}
	return json.Marshal(struct {
		Name   string `json:"name"`
		Major  int64  `json:"major"`
		Minor  int64  `json:"minor"`
		Status string `json:"status"`
	}{d.Name, d.Major, d.Minor, d.Status})
}

// hmDiskIOSection is the wire `disk_io` section. For "ok": inventory,
// devices (never null), window_ms only when a listed device is ok, reason
// only for inventory "partial". For "unavailable": reason.
type hmDiskIOSection struct {
	Status    string
	Reason    string
	IntervalS int
	Inventory string
	Devices   []hmDiskDevice
	WindowMs  int64
}

func (s hmDiskIOSection) MarshalJSON() ([]byte, error) {
	if s.Status != "ok" {
		return json.Marshal(struct {
			Status    string `json:"status"`
			IntervalS int    `json:"interval_s"`
			Reason    string `json:"reason"`
		}{s.Status, s.IntervalS, s.Reason})
	}
	devices := s.Devices
	if devices == nil {
		devices = []hmDiskDevice{}
	}
	return json.Marshal(struct {
		Status    string         `json:"status"`
		IntervalS int            `json:"interval_s"`
		Inventory string         `json:"inventory"`
		Devices   []hmDiskDevice `json:"devices"`
		WindowMs  int64          `json:"window_ms,omitempty"`
		Reason    string         `json:"reason,omitempty"`
	}{s.Status, s.IntervalS, s.Inventory, devices, s.WindowMs, s.Reason})
}

// hostDiskIOCollector keeps the selected devices of the previous successful
// read (one baseline map, replaced as a whole by every successful read), its
// monotonic time and sample key. Sample and Reset are safe for concurrent
// use; calls are serialized and each does bounded reads, without goroutines.
type hostDiskIOCollector struct {
	mu      sync.Mutex
	open    hmOpenFunc
	listDir hmListDirFunc
	mono    func() time.Duration
	base    *hmDiskBaseline
}

type hmDiskBaseline struct {
	key     hostMetricsSampleKey
	at      time.Duration
	devices map[string]hmDiskRecord
}

// newHostDiskIOCollector returns a collector without a baseline. A nil open
// reads the real /proc and /sys files, a nil listDir the real /sys/block,
// and a nil mono uses the process monotonic clock (never wall-clock time).
func newHostDiskIOCollector(open hmOpenFunc, listDir hmListDirFunc, mono func() time.Duration) *hostDiskIOCollector {
	if open == nil {
		open = hmOpenProc
	}
	if listDir == nil {
		listDir = hmListDir
	}
	if mono == nil {
		start := time.Now()
		mono = func() time.Duration { return time.Since(start) }
	}
	return &hostDiskIOCollector{open: open, listDir: listDir, mono: mono}
}

// Reset drops the baseline; the next sample lists every device as
// warming_up. Call it when collection stops or restarts.
func (c *hostDiskIOCollector) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.base = nil
}

var errHostMetricsExclude = errors.New("host metrics: invalid exclude_disks")

// Sample reads /proc/diskstats, lists /sys/block and reads the dev and
// removable attributes of each candidate, then returns the section for key
// with exclude (the configured exclude_disks, exact names). The error is
// only for an invalid key or exclude list (no read happens). See
// docs/host-metrics-collectors.md for the outcome and inventory rules.
func (c *hostDiskIOCollector) Sample(key hostMetricsSampleKey, exclude []string) (hmDiskIOSection, error) {
	if err := key.check(); err != nil {
		return hmDiskIOSection{}, err
	}
	if len(exclude) > hmMaxExcludeDisks {
		return hmDiskIOSection{}, errHostMetricsExclude
	}
	for _, name := range exclude {
		if !hmName.MatchString(name) {
			return hmDiskIOSection{}, errHostMetricsExclude
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	unavailable := func(reason string) hmDiskIOSection {
		return hmDiskIOSection{Status: "unavailable", Reason: reason, IntervalS: key.IntervalS}
	}
	stats, err := hmReadDiskstats(c.open)
	at := c.mono()
	if err != nil {
		c.base = nil
		return unavailable(hmReadReason(err)), nil
	}
	listed, err := c.listDir(hmSysBlock, hmSysBlockMaxEntries)
	if err != nil {
		c.base = nil
		return unavailable(hmReadReason(err)), nil
	}

	inSys := map[string]bool{}
	candidates := map[string]bool{}
	for _, name := range listed {
		if hmDiskFamily.MatchString(name) {
			inSys[name] = true
			candidates[name] = true
		}
	}
	for name := range stats.family {
		candidates[name] = true
	}
	names := make([]string, 0, len(candidates))
	for name := range candidates {
		if !slices.Contains(exclude, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	// Selection. Each candidate is selected (a record), listed as ambiguous,
	// not selected (removable), or a problem that makes the inventory
	// partial. The partial reason is the first selection problem in name
	// order; a delta problem (value_out_of_range, found after selection) is
	// the reason only when no selection problem exists.
	var selected []hmDiskRecord
	var entries []hmDiskDevice
	problem := ""
	fail := func(reason string) {
		if problem == "" {
			problem = reason
		}
	}
	for _, name := range names {
		records := stats.family[name]
		if len(name) > 32 {
			fail("unrepresentable_name")
			continue
		}
		if len(records) > 1 {
			entries = append(entries, hmDiskDevice{Name: name, Status: "ambiguous"})
			fail("duplicate_name")
			continue
		}
		removable, err := hmReadSysAttr(c.open, hmSysBlock+"/"+name+"/removable")
		if err != nil {
			fail(hmSysReason(err))
			continue
		}
		if removable == "1\n" {
			continue
		}
		if removable != "0\n" {
			fail(string(hmMalformed))
			continue
		}
		if len(records) == 0 || !inSys[name] {
			fail("inventory_changed")
			continue
		}
		rec := records[0]
		dev, err := hmReadSysAttr(c.open, hmSysBlock+"/"+name+"/dev")
		if err != nil {
			fail(hmSysReason(err))
			continue
		}
		if !hmDevMatches(dev, rec) {
			fail("inventory_changed")
			continue
		}
		if stats.numbers[rec.number()] > 1 {
			fail("duplicate_number")
			continue
		}
		selected = append(selected, rec)
	}

	prev := c.base
	devices := make(map[string]hmDiskRecord, len(selected))
	for _, rec := range selected {
		devices[rec.name] = rec
	}
	c.base = &hmDiskBaseline{key: key, at: at, devices: devices}
	if prev != nil && prev.key != key {
		prev = nil
	}
	var elapsed time.Duration
	if prev != nil {
		elapsed = at - prev.at
		if elapsed < time.Millisecond || elapsed > maxClockMs*time.Millisecond {
			return unavailable("invalid_window"), nil
		}
	}

	for _, rec := range selected {
		entry := hmDiskDevice{Name: rec.name, Major: int64(rec.major), Minor: int64(rec.minor), Status: "warming_up"}
		var old hmDiskRecord
		var seen bool
		if prev != nil {
			old, seen = prev.devices[rec.name]
		}
		switch {
		case !seen:
		case old.number() != rec.number():
			entry.Status = "counter_reset"
		default:
			delta, status := hmDiskDelta(old.counters, rec.counters)
			if status == "" {
				entry.Status = "ok"
				entry.Reads, entry.ReadBytes = delta[0], delta[1]
				entry.Writes, entry.WriteBytes = delta[2], delta[3]
				entry.IoMs = delta[4]
			} else if status == "counter_reset" {
				entry.Status = status
			} else {
				fail(status)
				continue
			}
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b hmDiskDevice) int { return strings.Compare(a.Name, b.Name) })

	section := hmDiskIOSection{Status: "ok", IntervalS: key.IntervalS, Inventory: "complete"}
	switch {
	case problem != "":
		section.Inventory, section.Reason = "partial", problem
	case len(entries) > hostMetricsMaxDisks:
		section.Inventory = "truncated"
	}
	if len(entries) > hostMetricsMaxDisks {
		entries = entries[:hostMetricsMaxDisks]
	}
	section.Devices = entries
	for _, d := range entries {
		if d.Status == "ok" {
			section.WindowMs = elapsed.Milliseconds()
			break
		}
	}
	return section, nil
}

// hmDevMatches checks that a sysfs dev attribute ("%u:%u\n") names the same
// device number as the diskstats line.
func hmDevMatches(dev string, rec hmDiskRecord) bool {
	text, ok := strings.CutSuffix(dev, "\n")
	if !ok {
		return false
	}
	major, minor, ok := strings.Cut(text, ":")
	if !ok {
		return false
	}
	ma, err1 := hmDecimal(major)
	mi, err2 := hmDecimal(minor)
	return err1 == nil && err2 == nil && ma == rec.major && mi == rec.minor
}

// hmDiskDelta returns reads, read bytes, writes, write bytes and io_ms
// deltas, or "counter_reset" when a consumed counter decreased (a reset,
// re-attachment or overflow; never wrapped), or "value_out_of_range" when
// a delta or a byte count exceeds 2⁵³−1.
func hmDiskDelta(old, cur [5]uint64) ([5]int64, string) {
	var out [5]int64
	for i := range cur {
		if cur[i] < old[i] {
			return out, "counter_reset"
		}
	}
	for i := range cur {
		d := cur[i] - old[i]
		if i == 1 || i == 3 { // sectors → bytes
			hi, lo := bits.Mul64(d, 512)
			if hi != 0 {
				return out, string(hmOutOfRange)
			}
			d = lo
		}
		if d > maxInt53 {
			return out, string(hmOutOfRange)
		}
		out[i] = int64(d)
	}
	return out, ""
}
