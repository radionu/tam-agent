package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"
)

// Monitoring wire foundation (F12-S4E1): pure checks and builders for the
// Center's signed monitoring endpoints (docs/host-monitoring.md,
// central/app/Monitoring/MonitoringEndpoint.php and HostMetricsParams.php).
//
// Everything here is a function of its arguments: nothing is fetched,
// stored, sent, scheduled or dequeued, and no capability is advertised. No
// production code calls these functions yet; the broker state machine that
// will (F12-S4E2) is a later slice.

const (
	monitoringAnswerMax   = 64 << 10 // bytes of a monitoring-config answer
	monitoringAnswerDepth = 2        // {"monitoring":{…},"server_time":…}
	monitoringDocDepth    = 8        // the Center decodes documents with depth 8
	monitoringReportMax   = 8192     // tam.monitoring.max_report_bytes
	monitoringReportDepth = 5        // MonitoringEndpoint::parse
	monitoringACKMax      = 1024
	monitoringACKDepth    = 1

	monitoringMinLifeMs = 60_000
	monitoringMaxLifeMs = 3_600_000

	monitoringFormat     = 1
	monitoringItemType   = "linux_host_metrics"
	monitoringItemSchema = 1
	monitoringMaxItems   = 8
	monitoringMaxGroups  = 16
	monitoringMaxTypes   = 16
	monitoringMaxInts    = 8
	monitoringMaxNames   = 16
	monitoringMaxExclude = 32
	monitoringMaxMessage = 200 // characters of error.message

	// Codes of an authenticated document that this edge cannot run. They
	// are classifications only: they never permit collection.
	monitoringUnsupportedDocument = "unsupported_document"
	monitoringUnsupportedItemType = "unsupported_item_type"
	monitoringInvalidParams       = "invalid_params"

	monitoringTimeLayout = "2006-01-02T15:04:05.000Z"
	monitoringMaxTimeMs  = 253402300799999 // 9999-12-31T23:59:59.999Z
)

var (
	mwHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	mwName  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	mwCode  = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	mwTime  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)

	mwAnswerMembers   = []string{"monitoring", "server_time"}
	mwEnvelopeMembers = []string{"format", "device_id", "registration_id", "request_jti", "config_seq", "document_sha256", "withheld", "document", "issued_at", "expires_at"}
	mwWithheld        = []string{"role_not_assigned", "capability_unknown", "capability_unsupported"}
	mwDocMembers      = []string{"config_seq", "device_id", "format", "items"}
	mwItemMembers     = []string{"enabled", "id", "params", "schema", "type"}
	mwParamsMembers   = []string{"fast_interval_s", "capacity_interval_s", "cpu", "memory", "disk_io", "volumes", "exclude_mounts", "exclude_disks"}
	mwParamGroups     = []string{"cpu", "memory", "disk_io", "volumes"}
	mwReportMembers   = []string{"report_id", "report_seq", "occurred_at", "config_seq", "document_sha256", "result", "running_seq", "running_sha256", "error", "capabilities", "items", "local_overrides"}
	mwResults         = []string{"applied", "rejected", "withheld"}
	mwItemStates      = []string{"active", "disabled", "error", "unsupported"}
	mwACKMembers      = []string{"result", "report_id", "report_seq", "outcome", "received_at"}
)

// ---------------------------------------------------------------------------
// Shared strict decoding

// mwDecode applies the strict parse rules of the Center (StrictJson): valid
// UTF-8 without lone surrogates, no duplicate member, exactly one value, at
// most maxDepth nested containers, integers within 64 bits, finite numbers,
// and a top-level object. Member presence is read from the decoded map,
// never inferred from Go zero values.
func mwDecode(data []byte, maxDepth int) (map[string]any, bool) {
	if validJSONUnicode(data) != nil || checkDuplicateKeys(data) != nil || jsonDepth(data) > maxDepth {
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
	object, ok := v.(map[string]any)
	return object, ok && hmNumbersParse(v)
}

// mwClosed reports whether object has exactly the listed members.
func mwClosed(object map[string]any, members []string) bool {
	if len(object) != len(members) {
		return false
	}
	for _, name := range members {
		if _, ok := object[name]; !ok {
			return false
		}
	}
	return true
}

// mwInt accepts a JSON integer literal from 0 to 2^53-1 (Fields::integer).
func mwInt(value any) (int64, bool) {
	i, ok := hmIntValue(value)
	return i, ok && i >= 0 && i <= maxInt53
}

// mwString returns value if it is a string matching pattern.
func mwString(value any, pattern *regexp.Regexp) (string, bool) {
	s, ok := value.(string)
	return s, ok && pattern.MatchString(s)
}

// mwParseTime parses a UTC time with exactly three fraction digits and
// returns Unix milliseconds. The text must be the canonical form of a real
// instant (no 24:00, February 30 or leap second).
func mwParseTime(value any) (int64, bool) {
	s, ok := value.(string)
	if !ok || !mwTime.MatchString(s) {
		return 0, false
	}
	t, err := time.Parse(monitoringTimeLayout, s)
	if err != nil || t.Format(monitoringTimeLayout) != s {
		return 0, false
	}
	return t.UnixMilli(), true
}

func mwFormatTime(ms int64) (string, bool) {
	if ms < 0 || ms > monitoringMaxTimeMs {
		return "", false
	}
	return time.UnixMilli(ms).UTC().Format(monitoringTimeLayout), true
}

func mwNumber(i int64) json.Number { return json.Number(strconv.FormatInt(i, 10)) }

func mwCanonical(v any) []byte {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		// Only values built by this file reach here: strings, integers,
		// booleans, nil, []any and map[string]any.
		panic(err)
	}
	return buf.Bytes()
}

// mwValidUTF8 reports whether every string and member name in a value
// built by this file is valid UTF-8. It must be checked before mwCanonical:
// writeJCSString ranges over the string and would write each invalid byte
// as U+FFFD, producing different but valid text instead of a refusal.
func mwValidUTF8(v any) bool {
	switch x := v.(type) {
	case string:
		return utf8.ValidString(x)
	case []any:
		for _, item := range x {
			if !mwValidUTF8(item) {
				return false
			}
		}
	case map[string]any:
		for k, item := range x {
			if !utf8.ValidString(k) || !mwValidUTF8(item) {
				return false
			}
		}
	}
	return true
}

func mwDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// monitoring-config answer

// monitoringBinding is what an answer must be bound to: the request's jti
// and the enrolled device and registration.
type monitoringBinding struct {
	RequestJTI     string
	DeviceID       string
	RegistrationID string
}

// monitoringAnswer is a trusted answer: the envelope is well formed, bound
// to the request and not expired, and a delivered document is authenticated
// by its digest. Withheld is "" when the document is delivered; Document is
// then the exact canonical bytes (otherwise nil).
type monitoringAnswer struct {
	ConfigSeq      int64
	DocumentSHA256 string
	Withheld       string
	Document       []byte
	IssuedAtMs     int64
	ExpiresAtMs    int64
}

// monitoringUntrusted is the refusal of an answer that proves nothing. Its
// sequence and digest must never be reported (also not as rejected),
// because the Center may never have issued that pair to this device.
type monitoringUntrusted string

func (e monitoringUntrusted) Error() string {
	return "monitoring answer untrusted: " + string(e)
}

// parseMonitoringAnswer classifies a 200 answer of GET monitoring-config.
// A nil error means trusted; every other outcome is monitoringUntrusted.
// Replay and same-sequence checks need the stored high-water and are done
// by the caller with compareMonitoringHigh.
func parseMonitoringAnswer(body []byte, b monitoringBinding, now time.Time) (monitoringAnswer, error) {
	var a monitoringAnswer
	if b.RequestJTI == "" || b.DeviceID == "" || b.RegistrationID == "" {
		return a, monitoringUntrusted("binding")
	}
	if len(body) > monitoringAnswerMax {
		return a, monitoringUntrusted("size")
	}
	top, ok := mwDecode(body, monitoringAnswerDepth)
	if !ok || !mwClosed(top, mwAnswerMembers) {
		return a, monitoringUntrusted("answer")
	}
	m, ok := top["monitoring"].(map[string]any)
	if !ok || !mwClosed(m, mwEnvelopeMembers) {
		return a, monitoringUntrusted("envelope")
	}
	if format, ok := hmIntValue(m["format"]); !ok || format != monitoringFormat {
		return a, monitoringUntrusted("format")
	}
	if m["device_id"] != b.DeviceID || m["registration_id"] != b.RegistrationID || m["request_jti"] != b.RequestJTI {
		return a, monitoringUntrusted("binding")
	}
	if a.ConfigSeq, ok = mwInt(m["config_seq"]); !ok {
		return a, monitoringUntrusted("config_seq")
	}
	if a.DocumentSHA256, ok = mwString(m["document_sha256"], mwHex64); !ok {
		return a, monitoringUntrusted("document_sha256")
	}

	issued, okIssued := mwParseTime(m["issued_at"])
	expires, okExpires := mwParseTime(m["expires_at"])
	if !okIssued || !okExpires || top["server_time"] != m["issued_at"] {
		return a, monitoringUntrusted("time")
	}
	if life := expires - issued; life < monitoringMinLifeMs || life > monitoringMaxLifeMs {
		return a, monitoringUntrusted("life")
	}
	if now.UnixMilli() >= expires {
		return a, monitoringUntrusted("expired")
	}
	a.IssuedAtMs, a.ExpiresAtMs = issued, expires

	// Exactly one of withheld and document is set.
	switch withheld, document := m["withheld"], m["document"]; {
	case withheld != nil && document == nil:
		reason, ok := withheld.(string)
		if !ok || !hmContains(mwWithheld, reason) {
			return a, monitoringUntrusted("withheld")
		}
		a.Withheld = reason
		return a, nil
	case withheld == nil && document != nil:
		text, ok := document.(string)
		if !ok {
			return a, monitoringUntrusted("document_encoding")
		}
		raw, ok := mwBase64URL(text)
		if !ok {
			return a, monitoringUntrusted("document_encoding")
		}
		if mwDigest(raw) != a.DocumentSHA256 {
			return a, monitoringUntrusted("document_digest")
		}
		if err := checkMonitoringDocumentBinding(raw, a.ConfigSeq, b.DeviceID); err != nil {
			return a, err
		}
		a.Document = raw
		return a, nil
	default:
		return a, monitoringUntrusted("withheld")
	}
}

// mwBase64URL decodes canonical unpadded base64url only (Base64Url::decode):
// no padding, no other alphabet, no line breaks (which the Go decoder
// would skip) and no non-zero trailing bits. Same rule as the Linux-only
// canonicalB64 of the managed manifest.
func mwBase64URL(s string) ([]byte, bool) {
	b, err := b64.DecodeString(s)
	return b, err == nil && b64.EncodeToString(b) == s
}

// checkMonitoringDocumentBinding: the document is strict JSON in exactly
// its canonical (JCS) form and names the envelope's sequence and device.
// Everything else about it is classified by checkMonitoringDocument.
func checkMonitoringDocumentBinding(raw []byte, seq int64, deviceID string) error {
	doc, ok := mwDecode(raw, monitoringDocDepth)
	if !ok {
		return monitoringUntrusted("document_json")
	}
	canonical, err := canonicalJSON(raw)
	if err != nil || !bytes.Equal(canonical, raw) {
		return monitoringUntrusted("document_canonical")
	}
	docSeq, ok := mwInt(doc["config_seq"])
	if !ok || docSeq != seq || doc["device_id"] != deviceID {
		return monitoringUntrusted("document_binding")
	}
	return nil
}

// monitoringHigh is the highest trusted (config_seq, document_sha256) pair
// the edge has accepted.
type monitoringHigh struct {
	Seq    int64
	SHA256 string
}

type monitoringOrder int

const (
	monitoringNewer    monitoringOrder = iota // no high-water yet, or a higher sequence
	monitoringSame                            // the same version again
	monitoringReplay                          // a lower sequence: ignore
	monitoringConflict                        // same sequence, other digest: untrusted
)

// compareMonitoringHigh orders a trusted answer's pair against the stored
// high-water (nil when none is stored). Versions are immutable, so the same
// sequence with another digest is a conflict, never a newer version.
func compareMonitoringHigh(high *monitoringHigh, seq int64, sha string) monitoringOrder {
	switch {
	case high == nil || seq > high.Seq:
		return monitoringNewer
	case seq < high.Seq:
		return monitoringReplay
	case sha != high.SHA256:
		return monitoringConflict
	default:
		return monitoringSame
	}
}

// ---------------------------------------------------------------------------
// Configuration document

// monitoringCapabilities is what a runtime declares it can run, in the
// report's wire shape. Slice order is kept on the wire.
type monitoringCapabilities struct {
	ConfigFormats []int64
	ItemTypes     map[string]monitoringTypeCapabilities
}

type monitoringTypeCapabilities struct {
	Schemas []int64
	Groups  []string
}

// hostMetricsParams is a validated linux_host_metrics schema 1 parameter
// set (HostMetricsParams). Exclusion lists are sorted by bytes, unique.
type hostMetricsParams struct {
	FastIntervalS     int64
	CapacityIntervalS int64
	CPU               bool
	Memory            bool
	DiskIO            bool
	Volumes           bool
	ExcludeMounts     []string
	ExcludeDisks      []string
}

type monitoringConfigItem struct {
	ID      string
	Enabled bool
	Type    string
	Schema  int64
	Params  hostMetricsParams
}

// monitoringConfig is a document this edge can run.
type monitoringConfig struct {
	ConfigSeq int64
	DeviceID  string
	Items     []monitoringConfigItem
}

// checkMonitoringCapabilities applies the Center's capability rules.
func checkMonitoringCapabilities(c monitoringCapabilities) error {
	return mwCapabilities(c.wire())
}

func (c monitoringCapabilities) wire() map[string]any {
	formats := make([]any, 0, len(c.ConfigFormats))
	for _, f := range c.ConfigFormats {
		formats = append(formats, mwNumber(f))
	}
	types := map[string]any{}
	for name, t := range c.ItemTypes {
		schemas := make([]any, 0, len(t.Schemas))
		for _, s := range t.Schemas {
			schemas = append(schemas, mwNumber(s))
		}
		groups := make([]any, 0, len(t.Groups))
		for _, g := range t.Groups {
			groups = append(groups, g)
		}
		types[name] = map[string]any{"schemas": schemas, "groups": groups}
	}
	return map[string]any{"config_formats": formats, "item_types": types}
}

func (c monitoringCapabilities) has(itemType string, schema int64) bool {
	t, ok := c.ItemTypes[itemType]
	if !ok {
		return false
	}
	for _, s := range t.Schemas {
		if s == schema {
			return true
		}
	}
	return false
}

// checkMonitoringDocument classifies the canonical bytes of a trusted
// document (monitoringAnswer.Document) against the capabilities of the
// runtime that would run it. It returns the runnable configuration with
// code "", or a code naming why this authenticated document is not
// supported. The error is for invalid input only (capabilities the Center
// would refuse, or bytes that did not pass parseMonitoringAnswer).
//
// Parameters are parsed only for item types and schemas this file knows
// (linux_host_metrics schema 1) and the capabilities declare; an unknown
// type or schema is never read with these rules.
func checkMonitoringDocument(raw []byte, caps monitoringCapabilities) (monitoringConfig, string, error) {
	var cfg monitoringConfig
	if err := checkMonitoringCapabilities(caps); err != nil {
		return cfg, "", err
	}
	doc, ok := mwDecode(raw, monitoringDocDepth)
	if !ok {
		return cfg, "", errors.New("monitoring document: not strict JSON")
	}
	if !mwClosed(doc, mwDocMembers) {
		return cfg, monitoringUnsupportedDocument, nil
	}
	if format, ok := hmIntValue(doc["format"]); !ok || format != monitoringFormat || !mwContainsInt(caps.ConfigFormats, monitoringFormat) {
		return cfg, monitoringUnsupportedDocument, nil
	}
	if cfg.ConfigSeq, ok = mwInt(doc["config_seq"]); !ok {
		return cfg, monitoringUnsupportedDocument, nil
	}
	if cfg.DeviceID, ok = doc["device_id"].(string); !ok {
		return cfg, monitoringUnsupportedDocument, nil
	}
	items, ok := doc["items"].([]any)
	if !ok || len(items) > monitoringMaxItems {
		return cfg, monitoringUnsupportedDocument, nil
	}

	// Structure of every item first, then types, then parameters, so the
	// code does not depend on item order.
	seenID, seenType := map[string]bool{}, map[string]bool{}
	for _, value := range items {
		item, ok := value.(map[string]any)
		if !ok || !mwClosed(item, mwItemMembers) {
			return cfg, monitoringUnsupportedDocument, nil
		}
		id, okID := mwString(item["id"], uuidV4)
		typ, okType := mwString(item["type"], mwName)
		_, okEnabled := item["enabled"].(bool)
		_, okSchema := hmIntValue(item["schema"])
		if !okID || !okType || !okEnabled || !okSchema || seenID[id] {
			return cfg, monitoringUnsupportedDocument, nil
		}
		// One collector set per type: two items of one type are not
		// runnable by this edge (the Center issues at most one item).
		if seenType[typ] {
			return cfg, monitoringUnsupportedDocument, nil
		}
		seenID[id], seenType[typ] = true, true
	}
	for _, value := range items {
		item := value.(map[string]any)
		schema, _ := hmIntValue(item["schema"])
		typ := item["type"].(string)
		if typ != monitoringItemType || schema != monitoringItemSchema || !caps.has(typ, schema) {
			return cfg, monitoringUnsupportedItemType, nil
		}
	}
	for _, value := range items {
		item := value.(map[string]any)
		params, ok := parseHostMetricsParams(item["params"])
		if !ok {
			return cfg, monitoringInvalidParams, nil
		}
		enabled := item["enabled"].(bool)
		if enabled {
			declared := caps.ItemTypes[monitoringItemType].Groups
			for i, on := range []bool{params.CPU, params.Memory, params.DiskIO, params.Volumes} {
				if on && !hmContains(declared, mwParamGroups[i]) {
					return cfg, monitoringUnsupportedItemType, nil
				}
			}
		}
		cfg.Items = append(cfg.Items, monitoringConfigItem{
			ID: item["id"].(string), Enabled: enabled, Type: monitoringItemType, Schema: monitoringItemSchema, Params: params,
		})
	}
	return cfg, "", nil
}

// parseHostMetricsParams mirrors HostMetricsParams::complete for the stored
// form: exactly the eight fields, bounded integer intervals, boolean
// groups, and exclusion lists of at most 32 valid entries in strictly
// increasing byte order (the Center stores them sorted and unique).
func parseHostMetricsParams(value any) (hostMetricsParams, bool) {
	var p hostMetricsParams
	params, ok := value.(map[string]any)
	if !ok || !mwClosed(params, mwParamsMembers) {
		return p, false
	}
	fast, okFast := hmIntValue(params["fast_interval_s"])
	capacity, okCapacity := hmIntValue(params["capacity_interval_s"])
	if !okFast || fast < 10 || fast > 600 || !okCapacity || capacity < 30 || capacity > 3600 {
		return p, false
	}
	p.FastIntervalS, p.CapacityIntervalS = fast, capacity
	for i, dst := range []*bool{&p.CPU, &p.Memory, &p.DiskIO, &p.Volumes} {
		if *dst, ok = params[mwParamGroups[i]].(bool); !ok {
			return p, false
		}
	}
	if p.ExcludeMounts, ok = mwSortedList(params["exclude_mounts"], hmConfigPath); !ok {
		return p, false
	}
	if p.ExcludeDisks, ok = mwSortedList(params["exclude_disks"], hmName.MatchString); !ok {
		return p, false
	}
	return p, true
}

func mwSortedList(value any, valid func(string) bool) ([]string, bool) {
	list, ok := value.([]any)
	if !ok || len(list) > monitoringMaxExclude {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for i, v := range list {
		s, ok := v.(string)
		if !ok || !valid(s) || i > 0 && s <= out[i-1] {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func mwContainsInt(list []int64, v int64) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Monitoring report

type monitoringVersion struct {
	Seq    int64
	SHA256 string
}

type monitoringReportError struct {
	Code    string
	Message string
}

// monitoringGroupState: an empty Reason is written as null (the Center
// refuses an empty reason code, so no valid value is lost).
type monitoringGroupState struct {
	State  string
	Reason string
}

type monitoringReportItem struct {
	ID     string
	Type   string
	State  string
	Groups map[string]monitoringGroupState
}

// monitoringStatement is what a report says, without its identity. Running
// and Error are nil for null.
type monitoringStatement struct {
	Config       monitoringVersion
	Result       string
	Running      *monitoringVersion
	Error        *monitoringReportError
	Capabilities monitoringCapabilities
	Items        []monitoringReportItem
}

// monitoringReport is one report with its identity.
type monitoringReport struct {
	ReportID     string
	ReportSeq    int64
	OccurredAtMs int64
	monitoringStatement
}

func (s monitoringStatement) itemsWire() []any {
	items := make([]any, 0, len(s.Items))
	for _, it := range s.Items {
		groups := map[string]any{}
		for name, g := range it.Groups {
			var reason any
			if g.Reason != "" {
				reason = g.Reason
			}
			groups[name] = map[string]any{"state": g.State, "reason": reason}
		}
		items = append(items, map[string]any{"id": it.ID, "type": it.Type, "state": it.State, "groups": groups})
	}
	return items
}

func (s monitoringStatement) runningWire() (seq, sha any) {
	if s.Running == nil {
		return nil, nil
	}
	return mwNumber(s.Running.Seq), s.Running.SHA256
}

func (r monitoringReport) wire() (map[string]any, error) {
	occurred, ok := mwFormatTime(r.OccurredAtMs)
	if !ok {
		return nil, errors.New("monitoring report: occurred_at out of range")
	}
	var reportErr any
	if r.Error != nil {
		reportErr = map[string]any{"code": r.Error.Code, "message": r.Error.Message}
	}
	runningSeq, runningSHA := r.runningWire()
	return map[string]any{
		"report_id":       r.ReportID,
		"report_seq":      mwNumber(r.ReportSeq),
		"occurred_at":     occurred,
		"config_seq":      mwNumber(r.Config.Seq),
		"document_sha256": r.Config.SHA256,
		"result":          r.Result,
		"running_seq":     runningSeq,
		"running_sha256":  runningSHA,
		"error":           reportErr,
		"capabilities":    r.Capabilities.wire(),
		"items":           r.itemsWire(),
		"local_overrides": []any{},
	}, nil
}

// buildMonitoringReport returns the canonical (JCS) request body of r, or
// an error when the Center's parse rules would refuse it (checked on the
// built bytes by checkMonitoringReportBody, including the 8192-byte limit).
// A typed string or member name that is not valid UTF-8 is refused before
// serialization, never replaced.
//
// This is a pure function of r. It cannot prove that the configuration and
// running pairs were issued to this device or that the items belong to the
// running version (the Center's checkBinding); the caller must only name
// pairs from trusted answers and items of the running document.
func buildMonitoringReport(r monitoringReport) ([]byte, error) {
	m, err := r.wire()
	if err != nil {
		return nil, err
	}
	if !mwValidUTF8(m) {
		return nil, errors.New("monitoring report: invalid UTF-8")
	}
	body := mwCanonical(m)
	if err := checkMonitoringReportBody(body); err != nil {
		return nil, err
	}
	return body, nil
}

// checkMonitoringReportBody mirrors MonitoringEndpoint::parse: the checks a
// report body must pass before the Center looks at its binding.
func checkMonitoringReportBody(body []byte) error {
	fail := func(code string) error { return errors.New("monitoring report: " + code) }
	if len(body) > monitoringReportMax {
		return fail("size")
	}
	r, ok := mwDecode(body, monitoringReportDepth)
	if !ok {
		return fail("json")
	}
	if !mwClosed(r, mwReportMembers) {
		return fail("members")
	}
	if _, ok := mwString(r["report_id"], uuidV4); !ok {
		return fail("report_id")
	}
	if seq, ok := mwInt(r["report_seq"]); !ok || seq < 1 {
		return fail("report_seq")
	}
	if _, ok := mwParseTime(r["occurred_at"]); !ok {
		return fail("occurred_at")
	}
	configSeq, ok := mwInt(r["config_seq"])
	if !ok {
		return fail("config_seq")
	}
	configSHA, ok := mwString(r["document_sha256"], mwHex64)
	if !ok {
		return fail("document_sha256")
	}
	result, _ := r["result"].(string)
	if !hmContains(mwResults, result) {
		return fail("result")
	}

	if (r["running_seq"] == nil) != (r["running_sha256"] == nil) {
		return fail("running_pair")
	}
	running := r["running_seq"] != nil
	var runningSeq int64
	var runningSHA string
	if running {
		if runningSeq, ok = mwInt(r["running_seq"]); !ok {
			return fail("running_seq")
		}
		if runningSHA, ok = mwString(r["running_sha256"], mwHex64); !ok {
			return fail("running_sha256")
		}
		if runningSeq > configSeq {
			return fail("running_after_config")
		}
	}

	hasError := r["error"] != nil
	if hasError {
		e, ok := r["error"].(map[string]any)
		if !ok || !mwClosed(e, []string{"code", "message"}) {
			return fail("error")
		}
		if _, ok := mwString(e["code"], mwCode); !ok {
			return fail("error.code")
		}
		if !mwText(e["message"], monitoringMaxMessage) {
			return fail("error.message")
		}
	}

	switch result {
	case "applied":
		if !running || runningSeq != configSeq || runningSHA != configSHA || hasError {
			return fail("applied_combination")
		}
	case "rejected":
		if !hasError || running && runningSeq == configSeq {
			return fail("rejected_combination")
		}
	case "withheld":
		if running || hasError {
			return fail("withheld_combination")
		}
	}

	if err := mwCapabilities(r["capabilities"]); err != nil {
		return err
	}
	items, ok := r["items"].([]any)
	if !ok || len(items) > monitoringMaxItems {
		return fail("items")
	}
	if err := mwReportItems(items); err != nil {
		return err
	}
	if !running && len(items) != 0 {
		return fail("items_without_running")
	}
	if overrides, ok := r["local_overrides"].([]any); !ok || len(overrides) != 0 {
		return fail("local_overrides")
	}
	return nil
}

// mwText mirrors Fields::text: a non-empty string of at most max
// characters without C0 control characters or DEL.
func mwText(value any, max int) bool {
	s, ok := value.(string)
	if !ok || s == "" || utf8.RuneCountInString(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func mwCapabilities(value any) error {
	fail := func(code string) error { return errors.New("monitoring capabilities: " + code) }
	c, ok := value.(map[string]any)
	if !ok || !mwClosed(c, []string{"config_formats", "item_types"}) {
		return fail("members")
	}
	if !mwIntList(c["config_formats"]) {
		return fail("config_formats")
	}
	types, ok := c["item_types"].(map[string]any)
	if !ok || len(types) > monitoringMaxTypes {
		return fail("item_types")
	}
	for name, value := range types {
		t, ok := value.(map[string]any)
		if !mwName.MatchString(name) || !ok || !mwClosed(t, []string{"schemas", "groups"}) {
			return fail("item_type")
		}
		if !mwIntList(t["schemas"]) {
			return fail("schemas")
		}
		if !mwNameList(t["groups"]) {
			return fail("groups")
		}
	}
	return nil
}

func mwIntList(value any) bool {
	list, ok := value.([]any)
	if !ok || len(list) > monitoringMaxInts {
		return false
	}
	seen := map[int64]bool{}
	for _, v := range list {
		i, ok := hmIntValue(v)
		if !ok || i < 1 || i > 1000 || seen[i] {
			return false
		}
		seen[i] = true
	}
	return true
}

func mwNameList(value any) bool {
	list, ok := value.([]any)
	if !ok || len(list) > monitoringMaxNames {
		return false
	}
	seen := map[string]bool{}
	for _, v := range list {
		s, ok := mwString(v, mwName)
		if !ok || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

func mwReportItems(items []any) error {
	fail := func(i int, code string) error { return fmt.Errorf("monitoring report: items[%d] %s", i, code) }
	seen := map[string]bool{}
	for i, value := range items {
		item, ok := value.(map[string]any)
		if !ok || !mwClosed(item, []string{"id", "type", "state", "groups"}) {
			return fail(i, "members")
		}
		id, ok := mwString(item["id"], uuidV4)
		if !ok {
			return fail(i, "id")
		}
		if seen[id] {
			return fail(i, "duplicate_id")
		}
		seen[id] = true
		if _, ok := mwString(item["type"], mwName); !ok {
			return fail(i, "type")
		}
		if state, _ := item["state"].(string); !hmContains(mwItemStates, state) {
			return fail(i, "state")
		}
		groups, ok := item["groups"].(map[string]any)
		if !ok || len(groups) > monitoringMaxGroups {
			return fail(i, "groups")
		}
		for name, value := range groups {
			g, ok := value.(map[string]any)
			if !mwName.MatchString(name) || !ok || !mwClosed(g, []string{"state", "reason"}) {
				return fail(i, "group")
			}
			if state, _ := g["state"].(string); !hmContains(mwItemStates, state) {
				return fail(i, "group.state")
			}
			if g["reason"] != nil {
				if _, ok := mwString(g["reason"], mwCode); !ok {
					return fail(i, "group.reason")
				}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Report key

// monitoringKey identifies what a statement says, for deciding whether a
// new report is needed. Major covers the versions, result, error code,
// running pair and capabilities (so a capability-only change is a major
// change); State covers the items with their item and group states and
// reasons, independent of item order. Report identity, time and the error
// message are not part of the key.
type monitoringKey struct {
	Major string
	State string
}

// monitoringReportKey refuses a statement that no report could carry. The
// probe build also checks UTF-8 of every string the key serializes.
func monitoringReportKey(s monitoringStatement) (monitoringKey, error) {
	probe := monitoringReport{ReportID: "00000000-0000-4000-8000-000000000000", ReportSeq: 1, monitoringStatement: s}
	if _, err := buildMonitoringReport(probe); err != nil {
		return monitoringKey{}, err
	}
	var errorCode any
	if s.Error != nil {
		errorCode = s.Error.Code
	}
	runningSeq, runningSHA := s.runningWire()
	major := map[string]any{
		"config_seq":      mwNumber(s.Config.Seq),
		"document_sha256": s.Config.SHA256,
		"result":          s.Result,
		"error_code":      errorCode,
		"running_seq":     runningSeq,
		"running_sha256":  runningSHA,
		"capabilities":    s.Capabilities.wire(),
	}
	items := s.itemsWire()
	sort.Slice(items, func(i, j int) bool {
		return items[i].(map[string]any)["id"].(string) < items[j].(map[string]any)["id"].(string)
	})
	return monitoringKey{Major: mwDigest(mwCanonical(major)), State: mwDigest(mwCanonical(items))}, nil
}

// ---------------------------------------------------------------------------
// Report acknowledgement

type monitoringACK struct {
	Duplicate    bool
	Outcome      string // "applied" or "stale"
	ReceivedAtMs int64
}

// parseMonitoringACK accepts only the acknowledgement of the given head
// report: closed members, the same report_id and report_seq, a known result
// and outcome, and a millisecond receive time. It only parses; dequeuing is
// the caller's decision.
func parseMonitoringACK(body []byte, headID string, headSeq int64) (monitoringACK, error) {
	var ack monitoringACK
	fail := func(code string) error { return errors.New("monitoring ack: " + code) }
	if !uuidV4.MatchString(headID) || headSeq < 1 || headSeq > maxInt53 {
		return ack, fail("head")
	}
	if len(body) > monitoringACKMax {
		return ack, fail("size")
	}
	a, ok := mwDecode(body, monitoringACKDepth)
	if !ok || !mwClosed(a, mwACKMembers) {
		return ack, fail("members")
	}
	switch a["result"] {
	case "accepted":
	case "duplicate":
		ack.Duplicate = true
	default:
		return ack, fail("result")
	}
	if a["report_id"] != headID {
		return ack, fail("report_id")
	}
	if seq, ok := mwInt(a["report_seq"]); !ok || seq != headSeq {
		return ack, fail("report_seq")
	}
	switch outcome := a["outcome"]; outcome {
	case "applied", "stale":
		ack.Outcome = outcome.(string)
	default:
		return ack, fail("outcome")
	}
	if ack.ReceivedAtMs, ok = mwParseTime(a["received_at"]); !ok {
		return ack, fail("received_at")
	}
	return ack, nil
}
