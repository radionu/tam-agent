package client

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
)

// Memory and swap collector for the host_metrics `memory` and `swap`
// sections (docs/host-metrics-collectors.md). Both come from one read of
// /proc/meminfo, whose "kB" values are KiB (kernel fs/proc/meminfo.c
// show_val_kb: pages << (PAGE_SHIFT − 10)), converted exactly × 1024:
//
//	memory: total = MemTotal, available = MemAvailable,
//	        used = total − available, free = MemFree,
//	        buff_cache = Buffers + Cached + SReclaimable (display only)
//	swap:   SwapTotal = 0 → not_configured,
//	        otherwise total = SwapTotal, free = SwapFree, used = total − free
//
// Without MemAvailable (kernels before 3.14) memory is `unsupported`; no
// estimate is made. Host view only: cgroup or container limits are not
// interpreted.

const (
	hmMeminfoMaxLine  = 256 // bytes per line, newline included
	hmMeminfoMaxLines = 512
	hmMaxKiB          = maxInt53 / 1024 // largest kB value whose bytes stay ≤ 2⁵³−1
)

var hmMeminfoFields = []string{"MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached", "SReclaimable", "SwapTotal", "SwapFree"}

// hmMeminfoField is one consumed field: bytes, or the reason it cannot be
// used. A field that is absent has neither.
type hmMeminfoField struct {
	present bool
	bytes   int64
	reason  string
}

// hmReadMeminfo reads /proc/meminfo through one open and read (captured
// contents, not an atomic snapshot). A file-level problem
// (open, read, size, line shape) is the returned error; a problem with one
// consumed field (malformed value, unit, duplicate, range) stays on that
// field so memory and swap fail independently. Other fields are only
// checked for the "Name:" shape.
func hmReadMeminfo(open hmOpenFunc) (map[string]hmMeminfoField, error) {
	f, err := open(hmProcMeminfo)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return hmParseMeminfo(f)
}

func hmParseMeminfo(r io.Reader) (map[string]hmMeminfoField, error) {
	br := bufio.NewReaderSize(r, hmMeminfoMaxLine)
	fields := map[string]hmMeminfoField{}
	for n := 0; ; n++ {
		line, err := hmReadLine(br)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if n == hmMeminfoMaxLines {
			return nil, hmTooLarge
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" {
			return nil, hmMalformed
		}
		if !hmContains(hmMeminfoFields, name) {
			continue
		}
		if fields[name].present || fields[name].reason != "" {
			fields[name] = hmMeminfoField{reason: "duplicate_field"}
			continue
		}
		fields[name] = hmMeminfoKiB(value)
	}
	if len(fields) == 0 {
		return nil, hmMalformed
	}
	return fields, nil
}

// hmMeminfoKiB parses " <padding><decimal> kB" into bytes.
func hmMeminfoKiB(value string) hmMeminfoField {
	digits, ok := strings.CutSuffix(strings.TrimLeft(value, " "), " kB")
	if !ok || len(value) == len(strings.TrimLeft(value, " ")) {
		return hmMeminfoField{reason: string(hmMalformed)}
	}
	kib, err := hmDecimal(digits)
	if err != nil {
		return hmMeminfoField{reason: hmReadReason(err)}
	}
	if kib > hmMaxKiB {
		return hmMeminfoField{reason: string(hmOutOfRange)}
	}
	return hmMeminfoField{present: true, bytes: int64(kib) * 1024}
}

// hmMemorySection and hmSwapSection are the wire sections. Values are
// marshalled only for status "ok"; reason for "unsupported"/"unavailable".
type hmMemorySection struct {
	Status         string
	Reason         string
	IntervalS      int
	TotalBytes     int64
	AvailableBytes int64
	UsedBytes      int64
	FreeBytes      int64
	BuffCacheBytes int64
}

type hmSwapSection struct {
	Status     string
	Reason     string
	IntervalS  int
	TotalBytes int64
	FreeBytes  int64
	UsedBytes  int64
}

func (s hmMemorySection) MarshalJSON() ([]byte, error) {
	if s.Status == "ok" {
		return json.Marshal(struct {
			Status         string `json:"status"`
			IntervalS      int    `json:"interval_s"`
			TotalBytes     int64  `json:"total_bytes"`
			AvailableBytes int64  `json:"available_bytes"`
			UsedBytes      int64  `json:"used_bytes"`
			FreeBytes      int64  `json:"free_bytes"`
			BuffCacheBytes int64  `json:"buff_cache_bytes"`
		}{s.Status, s.IntervalS, s.TotalBytes, s.AvailableBytes, s.UsedBytes, s.FreeBytes, s.BuffCacheBytes})
	}
	return hmMarshalNotOK(s.Status, s.IntervalS, s.Reason)
}

func (s hmSwapSection) MarshalJSON() ([]byte, error) {
	if s.Status == "ok" {
		return json.Marshal(struct {
			Status     string `json:"status"`
			IntervalS  int    `json:"interval_s"`
			TotalBytes int64  `json:"total_bytes"`
			FreeBytes  int64  `json:"free_bytes"`
			UsedBytes  int64  `json:"used_bytes"`
		}{s.Status, s.IntervalS, s.TotalBytes, s.FreeBytes, s.UsedBytes})
	}
	return hmMarshalNotOK(s.Status, s.IntervalS, s.Reason)
}

// hmMarshalNotOK marshals a section without values; reason is included
// when set (every status that requires one sets it).
func hmMarshalNotOK(status string, interval int, reason string) ([]byte, error) {
	if reason == "" {
		return json.Marshal(struct {
			Status    string `json:"status"`
			IntervalS int    `json:"interval_s"`
		}{status, interval})
	}
	return json.Marshal(struct {
		Status    string `json:"status"`
		IntervalS int    `json:"interval_s"`
		Reason    string `json:"reason"`
	}{status, interval, reason})
}

// hostMemoryCollector has no state besides the injected reader, so Sample
// is safe for concurrent use; each call does one bounded read.
type hostMemoryCollector struct {
	open hmOpenFunc
}

// newHostMemoryCollector: a nil open reads the real /proc.
func newHostMemoryCollector(open hmOpenFunc) *hostMemoryCollector {
	if open == nil {
		open = hmOpenProc
	}
	return &hostMemoryCollector{open: open}
}

// Sample reads /proc/meminfo once and returns the memory and swap sections
// for key. The error is only for an invalid key (no read happens).
func (c *hostMemoryCollector) Sample(key hostMetricsSampleKey) (hmMemorySection, hmSwapSection, error) {
	if err := key.check(); err != nil {
		return hmMemorySection{}, hmSwapSection{}, err
	}
	fields, err := hmReadMeminfo(c.open)
	if err != nil {
		reason := hmReadReason(err)
		return hmMemorySection{Status: "unavailable", Reason: reason, IntervalS: key.IntervalS},
			hmSwapSection{Status: "unavailable", Reason: reason, IntervalS: key.IntervalS}, nil
	}
	return hmMemory(fields, key.IntervalS), hmSwap(fields, key.IntervalS), nil
}

// hmFieldProblem returns the first reason among names, in order: a field
// error, then an absent field ("missing_field").
func hmFieldProblem(fields map[string]hmMeminfoField, names ...string) string {
	for _, name := range names {
		if r := fields[name].reason; r != "" {
			return r
		}
	}
	for _, name := range names {
		if !fields[name].present {
			return "missing_field"
		}
	}
	return ""
}

func hmMemory(fields map[string]hmMeminfoField, interval int) hmMemorySection {
	unavailable := func(reason string) hmMemorySection {
		return hmMemorySection{Status: "unavailable", Reason: reason, IntervalS: interval}
	}
	if r := hmFieldProblem(fields, "MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached", "SReclaimable"); r != "" {
		if r == "missing_field" && hmFieldProblem(fields, "MemTotal", "MemFree", "Buffers", "Cached", "SReclaimable") == "" {
			return hmMemorySection{Status: "unsupported", Reason: "mem_available_missing", IntervalS: interval}
		}
		return unavailable(r)
	}
	b := func(name string) int64 { return fields[name].bytes }
	total, available, free := b("MemTotal"), b("MemAvailable"), b("MemFree")
	buffCache := b("Buffers") + b("Cached") + b("SReclaimable") // each ≤ 2⁵³−1, no overflow
	if total < 1 || available > total || free > total || buffCache > total {
		return unavailable(string(hmInconsistent))
	}
	return hmMemorySection{
		Status: "ok", IntervalS: interval,
		TotalBytes: total, AvailableBytes: available, UsedBytes: total - available,
		FreeBytes: free, BuffCacheBytes: buffCache,
	}
}

func hmSwap(fields map[string]hmMeminfoField, interval int) hmSwapSection {
	if r := hmFieldProblem(fields, "SwapTotal", "SwapFree"); r != "" {
		return hmSwapSection{Status: "unavailable", Reason: r, IntervalS: interval}
	}
	total, free := fields["SwapTotal"].bytes, fields["SwapFree"].bytes
	switch {
	case free > total:
		return hmSwapSection{Status: "unavailable", Reason: string(hmInconsistent), IntervalS: interval}
	case total == 0:
		return hmSwapSection{Status: "not_configured", IntervalS: interval}
	}
	return hmSwapSection{Status: "ok", IntervalS: interval, TotalBytes: total, FreeBytes: free, UsedBytes: total - free}
}
