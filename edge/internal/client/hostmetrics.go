package client

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Strict validator of the host_metrics body, schema 1
// (docs/host-metrics-wire.md). Go counterpart of the central
// App\Telemetry\HostMetricsBody and the intake's
// tam.ingest.protocol.HostMetricsBody: the same checks in the same order,
// so all three return the same reason for the same bytes
// (central/tests/Fixtures/host-metrics-vectors.json).
//
// Not used by the broker, spool or sender yet: no collector produces the
// type and the managed batch validator still accepts heartbeats only.

const (
	hostMetricsMaxBody  = 65536 // canonical (JCS) body bytes, the intake's stored body limit
	hostMetricsMaxDepth = 8     // nesting; the body object is level 1
	hostMetricsMaxDisks = 64
	hostMetricsMaxVols  = 128
)

var (
	hmReason = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	hmName   = regexp.MustCompile(`^[a-z0-9][a-z0-9._!-]{0,31}$`)
	hmFsType = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,31}$`)
	hmInt    = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

	hmBodyMembers = []string{"item_id", "config_seq", "clock", "cpu", "memory", "swap", "disk_io", "volumes"}
	hmSections    = []string{"cpu", "memory", "swap", "disk_io", "volumes"}
)

// hmRange is an inclusive integer rule; any other rule is a kind name.
type hmRange [2]int64

var (
	hmFast    = hmRange{10, 600}
	hmCounter = hmRange{0, maxInt53}
	hmWindow  = hmRange{1, maxClockMs}
)

// hmSpec is a status object: member rules in schema order, members of
// every status, and per status the required and conditional members.
type hmSpec struct {
	order    []string
	rules    map[string]any
	always   []string
	statuses map[string][2][]string
}

func newHMSpec(always []string, statuses map[string][2][]string, pairs ...any) hmSpec {
	s := hmSpec{rules: map[string]any{}, always: always, statuses: statuses}
	for i := 0; i < len(pairs); i += 2 {
		s.order = append(s.order, pairs[i].(string))
		s.rules[pairs[i].(string)] = pairs[i+1]
	}
	return s
}

func hmNone() [2][]string { return [2][]string{} }

func hmNeeds(required ...string) [2][]string { return [2][]string{required, nil} }

var hmSpecs = map[string]hmSpec{
	"cpu": newHMSpec([]string{"interval_s"}, map[string][2][]string{
		"ok":         hmNeeds("window_ms", "total_ticks", "busy_ticks", "iowait_ticks", "steal_ticks", "logical_cpus"),
		"warming_up": hmNone(), "counter_reset": hmNone(), "cpu_set_changed": hmNone(), "unavailable": hmNeeds("reason")},
		"status", "status", "interval_s", hmFast, "window_ms", hmWindow, "total_ticks", hmRange{1, maxInt53},
		"busy_ticks", hmCounter, "iowait_ticks", hmCounter, "steal_ticks", hmCounter, "logical_cpus", hmRange{1, 8192}, "reason", "reason"),
	"memory": newHMSpec([]string{"interval_s"}, map[string][2][]string{
		"ok":          hmNeeds("total_bytes", "available_bytes", "used_bytes", "free_bytes", "buff_cache_bytes"),
		"unsupported": hmNeeds("reason"), "unavailable": hmNeeds("reason")},
		"status", "status", "interval_s", hmFast, "total_bytes", hmRange{1, maxInt53}, "available_bytes", hmCounter,
		"used_bytes", hmCounter, "free_bytes", hmCounter, "buff_cache_bytes", hmCounter, "reason", "reason"),
	"swap": newHMSpec([]string{"interval_s"}, map[string][2][]string{
		"ok": hmNeeds("total_bytes", "free_bytes", "used_bytes"), "not_configured": hmNone(), "unavailable": hmNeeds("reason")},
		"status", "status", "interval_s", hmFast, "total_bytes", hmRange{1, maxInt53}, "free_bytes", hmCounter, "used_bytes", hmCounter, "reason", "reason"),
	"disk_io": newHMSpec([]string{"interval_s"}, map[string][2][]string{
		"ok": {{"inventory", "devices"}, {"window_ms", "reason"}}, "unavailable": hmNeeds("reason")},
		"status", "status", "interval_s", hmFast, "inventory", "inventory", "devices", "devices", "window_ms", hmWindow, "reason", "reason"),
	"volumes": newHMSpec([]string{"interval_s"}, map[string][2][]string{
		"ok": {{"inventory", "items"}, {"reason"}}, "unavailable": hmNeeds("reason")},
		"status", "status", "interval_s", hmRange{30, 3600}, "inventory", "inventory", "items", "items", "reason", "reason"),
	"device": newHMSpec([]string{"name"}, map[string][2][]string{
		"ok":         hmNeeds("major", "minor", "read_bytes", "write_bytes", "reads", "writes", "io_ms"),
		"warming_up": hmNeeds("major", "minor"), "counter_reset": hmNeeds("major", "minor"), "ambiguous": hmNone()},
		"name", "name", "major", hmRange{0, 4095}, "minor", hmRange{0, 1048575}, "status", "status",
		"read_bytes", "sectors", "write_bytes", "sectors", "reads", hmCounter, "writes", hmCounter, "io_ms", hmCounter),
	"volume": newHMSpec([]string{"mount_point", "fs_type", "source", "major", "minor"}, map[string][2][]string{
		"ok":                hmNeeds("total_bytes", "used_bytes", "available_bytes", "reserved_bytes"),
		"permission_denied": hmNone(), "timeout": hmNone(), "sandbox_hidden": hmNone(), "error": hmNeeds("reason")},
		"mount_point", "mount_point", "fs_type", "fs_type", "source", "source", "major", hmRange{0, 4095}, "minor", hmRange{0, 1048575},
		"status", "status", "total_bytes", hmRange{1, maxInt53}, "used_bytes", hmCounter, "available_bytes", hmCounter,
		"reserved_bytes", hmCounter, "reason", "reason"),
}

// hmInvalid carries a reason out of the recursive checks.
type hmInvalid string

// validateHostMetricsBody returns "" for a valid body, otherwise the
// reason "<path>:<code>" (never a value or an unknown member name).
func validateHostMetricsBody(data []byte) (reason string) {
	body, ok := decodeHostMetricsBody(data)
	if !ok {
		return "body:not_json"
	}
	defer func() {
		if r := recover(); r != nil {
			invalid, ok := r.(hmInvalid)
			if !ok {
				panic(r)
			}
			reason = string(invalid)
		}
	}()
	hmBody(body)
	canonical, err := canonicalJSON(data)
	if err != nil {
		return "body:not_json"
	}
	if len(canonical) > hostMetricsMaxBody {
		return "body:size"
	}
	return ""
}

// decodeHostMetricsBody applies the shared parse rules: strict JSON (valid
// UTF-8, no lone surrogates, no duplicate members, one value), at most
// hostMetricsMaxDepth levels, integers within 64 bits and finite numbers.
func decodeHostMetricsBody(data []byte) (any, bool) {
	if validJSONUnicode(data) != nil || checkDuplicateKeys(data) != nil || jsonDepth(data) > hostMetricsMaxDepth {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, hmNumbersParse(v)
}

func jsonDepth(data []byte) int {
	depth, deepest, inString := 0, 0, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case inString:
		case c == '{' || c == '[':
			depth++
			deepest = max(deepest, depth)
		case c == '}' || c == ']':
			depth--
		}
	}
	return deepest
}

// hmNumbersParse refuses what the Java and PHP strict parsers refuse:
// integer literals beyond 64 bits and numbers that overflow to infinity.
func hmNumbersParse(v any) bool {
	switch x := v.(type) {
	case json.Number:
		if hmInt.MatchString(string(x)) {
			_, err := strconv.ParseInt(string(x), 10, 64)
			return err == nil
		}
		f, _ := strconv.ParseFloat(string(x), 64)
		return !math.IsInf(f, 0)
	case []any:
		for _, item := range x {
			if !hmNumbersParse(item) {
				return false
			}
		}
	case map[string]any:
		for _, item := range x {
			if !hmNumbersParse(item) {
				return false
			}
		}
	}
	return true
}

func hmFail(path, code string) { panic(hmInvalid(path + ":" + code)) }

func hmBody(v any) {
	body := hmObject("body", v, hmBodyMembers)
	hmRequired("body", body, "item_id")
	id, ok := body["item_id"].(string)
	if !ok {
		hmFail("body.item_id", "type")
	}
	if !uuidV4.MatchString(id) {
		hmFail("body.item_id", "format")
	}
	hmRequired("body", body, "config_seq")
	hmInteger("body.config_seq", body["config_seq"], 1, maxInt53)

	hmRequired("body", body, "clock")
	clock := hmObject("body.clock", body["clock"], []string{"offset_ms", "uncertainty_ms"})
	hmRequired("body.clock", clock, "offset_ms")
	hmInteger("body.clock.offset_ms", clock["offset_ms"], -maxClockMs, maxClockMs)
	hmRequired("body.clock", clock, "uncertainty_ms")
	if clock["uncertainty_ms"] != nil {
		hmInteger("body.clock.uncertainty_ms", clock["uncertainty_ms"], 0, maxClockMs)
	}

	present := false
	for _, s := range hmSections {
		_, has := body[s]
		present = present || has
	}
	if !present {
		hmFail("body", "no_section")
	}
	for _, s := range hmSections {
		if value, has := body[s]; has {
			hmSection(s, value)
		}
	}
}

func hmSection(name string, value any) {
	path := "body." + name
	if hmStatusObject(path, value, hmSpecs[name]) != "ok" {
		return
	}
	s := value.(map[string]any)

	if name == "disk_io" || name == "volumes" {
		key := "items"
		if name == "disk_io" {
			key = "devices"
		}
		entries := s[key].([]any)
		if name == "disk_io" {
			anyOK := false
			for _, d := range entries {
				anyOK = anyOK || d.(map[string]any)["status"] == "ok"
			}
			hmConditional(path, s, "window_ms", anyOK, hmWindow)
		}
		hmConditional(path, s, "reason", s["inventory"] == "partial", "reason")
		if s["inventory"] == "truncated" && len(entries) == 0 {
			hmFail(path, "inconsistent")
		}
		return
	}

	n := func(member string) int64 { i, _ := hmIntValue(s[member]); return i }
	var consistent bool
	switch name {
	case "cpu":
		consistent = n("busy_ticks")+n("iowait_ticks") <= n("total_ticks") && n("steal_ticks") <= n("busy_ticks")
	case "memory":
		consistent = n("available_bytes") <= n("total_bytes") && n("used_bytes") == n("total_bytes")-n("available_bytes") &&
			n("free_bytes") <= n("total_bytes") && n("buff_cache_bytes") <= n("total_bytes")
	case "swap":
		consistent = n("free_bytes") <= n("total_bytes") && n("used_bytes") == n("total_bytes")-n("free_bytes")
	}
	if !consistent {
		hmFail(path, "inconsistent")
	}
}

// hmStatusObject checks type, unknown members, status, members not allowed
// for the status, then the required members in schema order.
func hmStatusObject(path string, value any, spec hmSpec) string {
	object := hmObject(path, value, spec.order)
	hmRequired(path, object, "status")
	status, ok := object["status"].(string)
	if !ok {
		hmFail(path+".status", "type")
	}
	rule, ok := spec.statuses[status]
	if !ok {
		hmFail(path+".status", "value")
	}
	required := append(append([]string{}, spec.always...), rule[0]...)
	for _, member := range spec.order {
		if _, has := object[member]; has && member != "status" && !hmContains(required, member) && !hmContains(rule[1], member) {
			hmFail(path+"."+member, "unexpected")
		}
	}
	for _, member := range spec.order {
		if hmContains(required, member) {
			hmRequired(path, object, member)
			hmMember(path+"."+member, object[member], spec.rules[member])
		}
	}
	return status
}

func hmConditional(path string, object map[string]any, member string, wanted bool, rule any) {
	_, has := object[member]
	switch {
	case wanted:
		hmRequired(path, object, member)
		hmMember(path+"."+member, object[member], rule)
	case has:
		hmFail(path+"."+member, "unexpected")
	}
}

func hmMember(path string, value any, rule any) {
	if r, ok := rule.(hmRange); ok {
		hmInteger(path, value, r[0], r[1])
		return
	}
	switch rule.(string) {
	case "reason":
		hmPattern(path, value, hmReason, 1, 64)
	case "name":
		hmPattern(path, value, hmName, 1, 32)
	case "fs_type":
		hmPattern(path, value, hmFsType, 1, 32)
	case "inventory":
		s, ok := value.(string)
		if !ok {
			hmFail(path, "type")
		}
		if s != "complete" && s != "partial" && s != "truncated" {
			hmFail(path, "value")
		}
	case "sectors":
		if hmInteger(path, value, 0, maxInt53)%512 != 0 {
			hmFail(path, "inconsistent")
		}
	case "mount_point":
		hmMountPoint(path, value)
	case "source":
		hmText(path, value, 0, 256)
	case "devices":
		hmList(path, value, hostMetricsMaxDisks, "device", "name", "duplicate_name")
	case "items":
		hmList(path, value, hostMetricsMaxVols, "volume", "mount_point", "duplicate_mount_point")
	default:
		panic("unknown host_metrics rule " + rule.(string))
	}
}

// hmList checks entries in order, then strictly ascending keys (UTF-8 byte
// order, which Go string comparison is), then unique device numbers.
func hmList(path string, value any, limit int, entry, key, duplicate string) {
	items, ok := value.([]any)
	if !ok {
		hmFail(path, "type")
	}
	if len(items) > limit {
		hmFail(path, "count")
	}
	for i, item := range items {
		p := path + "." + strconv.Itoa(i)
		if hmStatusObject(p, item, hmSpecs[entry]) == "ok" && entry == "volume" {
			m := item.(map[string]any)
			n := func(member string) int64 { v, _ := hmIntValue(m[member]); return v }
			if n("used_bytes")+n("available_bytes")+n("reserved_bytes") != n("total_bytes") {
				hmFail(p, "inconsistent")
			}
		}
	}
	for i := 1; i < len(items); i++ {
		cur, prev := items[i].(map[string]any)[key].(string), items[i-1].(map[string]any)[key].(string)
		if cur == prev {
			hmFail(path+"."+strconv.Itoa(i), duplicate)
		}
		if cur < prev {
			hmFail(path+"."+strconv.Itoa(i), "order")
		}
	}
	seen := map[[2]int64]bool{}
	for i, item := range items {
		m := item.(map[string]any)
		if _, has := m["major"]; !has {
			continue
		}
		major, _ := hmIntValue(m["major"])
		minor, _ := hmIntValue(m["minor"])
		if seen[[2]int64{major, minor}] {
			hmFail(path+"."+strconv.Itoa(i), "duplicate_number")
		}
		seen[[2]int64{major, minor}] = true
	}
}

func hmObject(path string, value any, members []string) map[string]any {
	object, ok := value.(map[string]any)
	if !ok {
		hmFail(path, "type")
	}
	for name := range object {
		if !hmContains(members, name) {
			hmFail(path, "unknown_member")
		}
	}
	return object
}

func hmRequired(path string, object map[string]any, member string) {
	if _, has := object[member]; !has {
		hmFail(path+"."+member, "missing")
	}
}

// hmIntValue accepts JSON integer literals only (no fraction or exponent,
// never booleans or strings); decodeHostMetricsBody bounded them to 64 bits.
func hmIntValue(value any) (int64, bool) {
	n, ok := value.(json.Number)
	if !ok || !hmInt.MatchString(string(n)) {
		return 0, false
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	return i, err == nil
}

func hmInteger(path string, value any, lo, hi int64) int64 {
	i, ok := hmIntValue(value)
	if !ok {
		hmFail(path, "type")
	}
	if i < lo || i > hi {
		hmFail(path, "range")
	}
	return i
}

func hmPattern(path string, value any, pattern *regexp.Regexp, lo, hi int) {
	if !pattern.MatchString(hmLength(path, value, lo, hi)) {
		hmFail(path, "format")
	}
}

// hmText refuses C0, DEL, C1, bidi marks/embeddings/isolates, line and
// paragraph separators and BOM (a fixed list, independent of Unicode tables).
func hmText(path string, value any, lo, hi int) string {
	s := hmLength(path, value, lo, hi)
	for _, r := range s {
		if r <= 0x1f || r >= 0x7f && r <= 0x9f || r == 0x200e || r == 0x200f || r >= 0x2028 && r <= 0x202e ||
			r >= 0x2066 && r <= 0x2069 || r == 0xfeff {
			hmFail(path, "format")
		}
	}
	return s
}

// hmMountPoint: absolute and normalized, "/" or non-empty segments other
// than "." and "..", no trailing "/".
func hmMountPoint(path string, value any) {
	s := hmText(path, value, 1, 512)
	if s == "/" {
		return
	}
	if s[0] != '/' {
		hmFail(path, "format")
	}
	for _, segment := range strings.Split(s[1:], "/") {
		if segment == "" || segment == "." || segment == ".." {
			hmFail(path, "format")
		}
	}
}

// hmLength: a string of lo to hi UTF-8 bytes.
func hmLength(path string, value any, lo, hi int) string {
	s, ok := value.(string)
	if !ok {
		hmFail(path, "type")
	}
	if len(s) < lo || len(s) > hi {
		hmFail(path, "length")
	}
	return s
}

func hmContains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}
