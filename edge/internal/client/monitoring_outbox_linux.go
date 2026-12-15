//go:build linux

package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// Monitoring report outbox (F12-S4E2A): durable reservation, single-slot
// outbox and acknowledgement primitives for monitoring reports, kept in one
// closed state file of a caller-supplied, already verified directory.
//
// Nothing here fetches, sends, schedules or retries, chooses a production
// path, or initializes or recovers state on its own. Opening absent state is
// always an error; only the explicit create-new operation makes a file.
// Since F12-S4H2D1/D2 the supervisor opens the existing state of an active
// binding and its tick and operator continuation call these operations.
//
// Report state is kept apart from configuration state on purpose: its
// atomicity never depends on a write of another file.
//
// F12-S4F3: state format 2 also keeps the key and occurred_at of the last
// acknowledged report, taken from its stored head entry, so a caller can
// tell after a restart whether a statement was already reported
// (compareReportKey). Format-1 state (F12-S4E2A) is still read under its own
// rules and is never rewritten on open; the first ordinary change writes
// format 2 with every earlier fact and the acknowledged key unknown.
//
// F12-S4F4: a refusal is applied only together with the context of the
// request it answered (reportSentHead), checked against the current head
// under the same lock as the decision and its commit.
//
// F12-S4H2A: state format 3 adds the bounded retry ledger of the exact
// pending head (member retry, see reportRetry). Formats 1 and 2 are still
// read under their own rules and never rewritten on open; the first ordinary
// change writes format 3 with retry null and every earlier fact unchanged.
// A format-2 reader refuses format 3. Nothing here keeps time, sends,
// schedules or loops: the caller decides when a send is due.

const (
	reportStateFormat   = 3     // the only format written (F12-S4H2A)
	reportStateFormatV2 = 2     // F12-S4F3 format, read only
	reportStateFormatV1 = 1     // F12-S4E2A format, read only
	reportStateMax      = 32768 // bytes of the state file
	reportStateDepth    = 3     // format 3: retry.authorization
	reportStateDepthV2  = 2     // formats 1 and 2

	// reportRetryBudget is the number of requests carrying the exact head
	// that one authorization permits once a binding refusal opened the
	// retry episode (the refused request is the first). [ENG] value.
	reportRetryBudget = 5
	// reportRetryMaxContinuations bounds the continuation counter.
	reportRetryMaxContinuations = 1 << 31
	reportRetryReasonMax        = 256 // bytes of an authorization reason
	reportRetryAtLocalMax       = 64  // bytes of an authorization time

	reportInterventionStale        = "stale_outcome"
	reportInterventionConflict     = "report_conflict"
	reportInterventionSeqConflict  = "report_seq_conflict"
	reportRefusalCapacityExhausted = "report_capacity_exhausted"

	// Binding refusals (F12-S4H2A): they open or continue a retry episode of
	// the head; the head is kept.
	reportRetryUnknownConfig        = "unknown_config"
	reportRetryConfigDigestMismatch = "config_digest_mismatch"
	reportRetryUnknownItem          = "unknown_item"
)

var (
	errReportStateMissing  = errors.New("monitoring report state: missing")
	errReportStateExists   = errors.New("monitoring report state: already exists")
	errReportBusy          = errors.New("monitoring report outbox: slot full")
	errReportSeqExhausted  = errors.New("monitoring report outbox: report_seq exhausted")
	errReportIntervention  = errors.New("monitoring report outbox: intervention required")
	errReportNoPending     = errors.New("monitoring report outbox: no pending report")
	errReportUncertain     = errors.New("monitoring report state: commit outcome uncertain")
	errReportHandleInvalid = errors.New("monitoring report outbox: handle invalid")
	// F12-S4F4: a refusal names the sent report it answers.
	errReportSentHeadInvalid = errors.New("monitoring report outbox: invalid sent report context")
	errReportNotSentHead     = errors.New("monitoring report outbox: refusal is not for the pending report")
	// F12-S4H2A: bounded retry of the exact head.
	errReportRetryWait          = errors.New("monitoring report outbox: binding refusal recorded, retry later")
	errReportRetryExhausted     = errors.New("monitoring report outbox: retry budget exhausted")
	errReportRetryNotExhausted  = errors.New("monitoring report outbox: no exhausted retry to continue")
	errReportRetryAuthorization = errors.New("monitoring report outbox: invalid continuation authorization")
	errReportRetryContinuations = errors.New("monitoring report outbox: continuation counter exhausted")

	reportStateName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}\.json$`)
	// Existing closed state files and the name proposed by F12-S4D are never
	// used by this module.
	// F12-S4H2A adds the write-ahead guard and the activation marker.
	reportStateReserved = []string{"state.json", "highwater.json", "journal.json", "monitoring.json", monitoringGuardName, monitoringActivationName}

	mwOutboxMembersV2     = []string{"device_id", "format", "intervention", "last_ack", "pending", "registration_id", "report_seq"}
	mwOutboxMembers       = []string{"device_id", "format", "intervention", "last_ack", "pending", "registration_id", "report_seq", "retry"}
	mwOutboxRetry         = []string{"authorization", "body_sha256", "code", "continuations", "report_id", "report_seq", "sends"}
	mwOutboxAuthorization = []string{"at_local", "body_sha256", "peer_uid", "reason", "report_id", "report_seq", "seq"}
	mwOutboxRetryCodes    = []string{reportRetryUnknownConfig, reportRetryConfigDigestMismatch, reportRetryUnknownItem}
	reportRetryAtLocal    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$`)
	mwOutboxPending       = []string{"body", "body_sha256", "major", "report_id", "report_seq", "state"}
	mwOutboxACKV1         = []string{"outcome", "received_at", "report_id", "report_seq", "result"}
	mwOutboxACK           = []string{"major", "occurred_at", "outcome", "received_at", "report_id", "report_seq", "result", "state"}
	mwOutboxIntervention  = []string{"code", "received_at", "report_id", "report_seq"}
	mwOutboxInterventions = []string{reportInterventionStale, reportInterventionConflict, reportInterventionSeqConflict}
)

// reportOutboxBinding is the enrolled identity the state belongs to.
type reportOutboxBinding struct {
	DeviceID       string
	RegistrationID string
}

// reportPending is a reserved report. Body is the exact request body.
type reportPending struct {
	ReportID   string
	ReportSeq  int64
	Body       []byte
	BodySHA256 string
	Key        monitoringKey
}

type reportACKRecord struct {
	ReportID     string
	ReportSeq    int64
	Result       string // "accepted" or "duplicate"
	Outcome      string // always "applied"
	ReceivedAtMs int64
	// Key and OccurredAtMs are those of the acknowledged report, copied from
	// its stored head entry when it was dequeued. Both are nil (unknown)
	// only for an acknowledgement carried over from format-1 state; they are
	// never inferred from the acknowledgement or from another statement.
	Key          *monitoringKey
	OccurredAtMs *int64
}

// reportIntervention stops all reservation and sending. ReceivedAtMs is set
// for a stale acknowledgement only.
type reportIntervention struct {
	Code         string
	ReportID     string
	ReportSeq    int64
	ReceivedAtMs *int64
}

// reportRetry is the retry ledger of the exact pending head (format 3). It
// exists only after a binding refusal of that head was durably recorded and
// is removed only together with the head (applied acknowledgement).
// Sends counts the requests of the current authorization that carried the
// head, the refused request that opened the episode included; it is
// incremented before each further request (ReserveSend) and never reset by
// reopening. Values held in a reportState are never changed in place.
type reportRetry struct {
	Code          string // last binding refusal code of this head
	ReportID      string
	ReportSeq     int64
	BodySHA256    string
	Sends         int64
	Continuations int64
	Authorization *reportRetryAuthorization // last continuation only; nil before the first
}

// reportRetryAuthorization is the bounded audit record of the last explicit
// continuation, written in the same commit as the budget reset. AtLocal is
// the local wall time the operator path supplied (informational, never used
// for decisions); PeerUID is the local IPC peer uid (always 0). No remote
// human identity is recorded.
type reportRetryAuthorization struct {
	Seq        int64 // == Continuations of the same ledger
	Reason     string
	AtLocal    string
	ReportID   string
	ReportSeq  int64
	BodySHA256 string
	PeerUID    int64
}

type reportState struct {
	Binding      reportOutboxBinding
	ReportSeq    int64 // last reserved report_seq
	Pending      *reportPending
	LastACK      *reportACKRecord
	Intervention *reportIntervention
	Retry        *reportRetry
}

type reportOutboxStatus struct {
	ReportSeq    int64
	Pending      *reportPending
	LastACK      *reportACKRecord
	Intervention *reportIntervention
	Retry        *reportRetry
}

type reportACKEffect int

const (
	reportACKNone         reportACKEffect = iota
	reportACKDequeued                     // applied: head removed, ACK kept
	reportACKRepeated                     // exact repeat of the last ACK, slot empty: nothing changed
	reportACKIntervention                 // stale: head kept, intervention persisted
)

// reportOutbox is an open, exclusively locked state file. Lock order: the
// storage lock is taken once by create/open before the handle exists; every
// operation then takes mu. The storage lock is held until Close.
type reportOutbox struct {
	mu      sync.Mutex
	dir     *managedDir
	name    string
	lock    io.Closer
	st      reportState
	invalid error // set once a commit outcome is uncertain; never cleared
	closed  bool

	// Test-only hooks; always nil in the program. fault is called at the
	// named commit points (and between a refusal decision and its commit)
	// and may return an error or end the process.
	fault func(point string) error
	newID func() (string, error)
}

func (p reportPending) clone() reportPending {
	p.Body = append([]byte(nil), p.Body...)
	return p
}

func (a reportACKRecord) clone() reportACKRecord {
	if a.Key != nil {
		k := *a.Key
		a.Key = &k
	}
	if a.OccurredAtMs != nil {
		at := *a.OccurredAtMs
		a.OccurredAtMs = &at
	}
	return a
}

// clone returns a deep copy; the authorization is never shared.
func (r reportRetry) clone() reportRetry {
	if r.Authorization != nil {
		a := *r.Authorization
		r.Authorization = &a
	}
	return r
}

// exhausted reports whether the current authorization permits no request.
func (r reportRetry) exhausted() bool { return r.Sends >= reportRetryBudget }

func checkReportStateName(name string) error {
	if !reportStateName.MatchString(name) || !safeName(name) || hmContains(reportStateReserved, name) {
		return errors.New("monitoring report state: unsafe or reserved name")
	}
	return nil
}

func checkReportBinding(b reportOutboxBinding) error {
	if !uuidAny.MatchString(b.DeviceID) || !uuidAny.MatchString(b.RegistrationID) {
		return errors.New("monitoring report state: invalid binding")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Encoding and validation

func (s reportState) wire() map[string]any {
	m := map[string]any{
		"device_id":       s.Binding.DeviceID,
		"format":          mwNumber(reportStateFormat),
		"intervention":    nil,
		"last_ack":        nil,
		"pending":         nil,
		"registration_id": s.Binding.RegistrationID,
		"report_seq":      mwNumber(s.ReportSeq),
		"retry":           nil,
	}
	if r := s.Retry; r != nil {
		var auth any
		if a := r.Authorization; a != nil {
			auth = map[string]any{
				"at_local": a.AtLocal, "body_sha256": a.BodySHA256, "peer_uid": mwNumber(a.PeerUID), "reason": a.Reason,
				"report_id": a.ReportID, "report_seq": mwNumber(a.ReportSeq), "seq": mwNumber(a.Seq),
			}
		}
		m["retry"] = map[string]any{
			"authorization": auth, "body_sha256": r.BodySHA256, "code": r.Code, "continuations": mwNumber(r.Continuations),
			"report_id": r.ReportID, "report_seq": mwNumber(r.ReportSeq), "sends": mwNumber(r.Sends),
		}
	}
	if p := s.Pending; p != nil {
		m["pending"] = map[string]any{
			"body": string(p.Body), "body_sha256": p.BodySHA256, "major": p.Key.Major,
			"report_id": p.ReportID, "report_seq": mwNumber(p.ReportSeq), "state": p.Key.State,
		}
	}
	if a := s.LastACK; a != nil {
		at, _ := mwFormatTime(a.ReceivedAtMs)
		// A partial key/time triple, or an occurred_at that cannot be
		// written exactly, is written as a partial triple and refused by the
		// decode check of encodeReportState.
		var major, state, occurred any
		if a.Key != nil {
			major, state = a.Key.Major, a.Key.State
		}
		if a.OccurredAtMs != nil {
			if text, ok := reportFormatHeadTime(*a.OccurredAtMs); ok {
				occurred = text
			}
		}
		m["last_ack"] = map[string]any{
			"major": major, "occurred_at": occurred, "outcome": a.Outcome, "received_at": at,
			"report_id": a.ReportID, "report_seq": mwNumber(a.ReportSeq), "result": a.Result, "state": state,
		}
	}
	if i := s.Intervention; i != nil {
		var at any
		if i.ReceivedAtMs != nil {
			at, _ = mwFormatTime(*i.ReceivedAtMs)
		}
		m["intervention"] = map[string]any{
			"code": i.Code, "received_at": at, "report_id": i.ReportID, "report_seq": mwNumber(i.ReportSeq),
		}
	}
	return m
}

// reportFormatHeadTime writes last_ack.occurred_at, a time copied from a
// stored head body. Any time mwParseTime accepts there (years 0000-9999,
// including before 1970, which a format-1 head may hold) is written as the
// same canonical text; anything else is refused. It is deliberately not
// mwFormatTime, whose range (1970-9999) still applies to every other time
// written, received_at included.
func reportFormatHeadTime(ms int64) (string, bool) {
	text := time.UnixMilli(ms).UTC().Format(monitoringTimeLayout)
	if back, ok := mwParseTime(text); !ok || back != ms {
		return "", false
	}
	return text, true
}

// encodeReportState returns the canonical format-3 bytes of s after checking
// that they decode to the same state under the load rules.
func encodeReportState(s reportState) ([]byte, error) {
	m := s.wire()
	if !mwValidUTF8(m) {
		return nil, errors.New("monitoring report state: invalid UTF-8")
	}
	data := mwCanonical(m)
	back, err := decodeReportState(data, s.Binding)
	if err != nil {
		return nil, fmt.Errorf("monitoring report state: refusing to write invalid state: %w", err)
	}
	if !sameReportState(back, s) {
		return nil, errors.New("monitoring report state: refusing to write state that does not read back equal")
	}
	return data, nil
}

func sameReportState(a, b reportState) bool {
	samePending := func(x, y *reportPending) bool {
		if x == nil || y == nil {
			return x == y
		}
		return x.ReportID == y.ReportID && x.ReportSeq == y.ReportSeq && bytes.Equal(x.Body, y.Body) && x.BodySHA256 == y.BodySHA256 && x.Key == y.Key
	}
	sameKey := func(x, y *monitoringKey) bool { return x == y || (x != nil && y != nil && *x == *y) }
	sameTime := func(x, y *int64) bool { return x == y || (x != nil && y != nil && *x == *y) }
	sameACK := func(x, y *reportACKRecord) bool {
		if x == nil || y == nil {
			return x == y
		}
		return x.ReportID == y.ReportID && x.ReportSeq == y.ReportSeq && x.Result == y.Result && x.Outcome == y.Outcome &&
			x.ReceivedAtMs == y.ReceivedAtMs && sameKey(x.Key, y.Key) && sameTime(x.OccurredAtMs, y.OccurredAtMs)
	}
	sameIntervention := func(x, y *reportIntervention) bool {
		if x == nil || y == nil {
			return x == y
		}
		return x.Code == y.Code && x.ReportID == y.ReportID && x.ReportSeq == y.ReportSeq && sameTime(x.ReceivedAtMs, y.ReceivedAtMs)
	}
	sameRetry := func(x, y *reportRetry) bool {
		if x == nil || y == nil {
			return x == y
		}
		if (x.Authorization == nil) != (y.Authorization == nil) || (x.Authorization != nil && *x.Authorization != *y.Authorization) {
			return false
		}
		return x.Code == y.Code && x.ReportID == y.ReportID && x.ReportSeq == y.ReportSeq && x.BodySHA256 == y.BodySHA256 &&
			x.Sends == y.Sends && x.Continuations == y.Continuations
	}
	return a.Binding == b.Binding && a.ReportSeq == b.ReportSeq && samePending(a.Pending, b.Pending) &&
		sameACK(a.LastACK, b.LastACK) && sameIntervention(a.Intervention, b.Intervention) && sameRetry(a.Retry, b.Retry)
}

// decodeReportState applies the closed schema and every invariant of the
// state file. The bytes must be exactly the canonical form of themselves
// (checked on the parsed members, never by re-encoding: older bytes are not
// compared with the format-3 encoding). Formats 1 and 2 are read with their
// own member sets (no retry member, nesting depth 2); format 1 yields
// acknowledgements with an unknown key. A format-3 file is never read as an
// older format.
func decodeReportState(data []byte, b reportOutboxBinding) (reportState, error) {
	var s reportState
	fail := func(code string) (reportState, error) {
		return reportState{}, errors.New("monitoring report state: " + code)
	}
	if len(data) > reportStateMax {
		return fail("size")
	}
	m, ok := mwDecode(data, reportStateDepth)
	if !ok {
		return fail("members")
	}
	format, ok := mwInt(m["format"])
	if !ok || (format != reportStateFormat && format != reportStateFormatV2 && format != reportStateFormatV1) {
		return fail("format")
	}
	members := mwOutboxMembers
	if format != reportStateFormat {
		members = mwOutboxMembersV2
		if jsonDepth(data) > reportStateDepthV2 {
			return fail("members")
		}
	}
	if !mwClosed(m, members) {
		return fail("members")
	}
	if !bytes.Equal(mwCanonical(m), data) {
		return fail("not_canonical")
	}
	ackMembers := mwOutboxACK
	if format == reportStateFormatV1 {
		ackMembers = mwOutboxACKV1
	}
	dev, ok1 := mwString(m["device_id"], uuidAny)
	reg, ok2 := mwString(m["registration_id"], uuidAny)
	if !ok1 || !ok2 {
		return fail("binding")
	}
	if dev != b.DeviceID || reg != b.RegistrationID {
		return fail("foreign")
	}
	s.Binding = reportOutboxBinding{dev, reg}
	if s.ReportSeq, ok = mwInt(m["report_seq"]); !ok {
		return fail("report_seq")
	}

	if v := m["pending"]; v != nil {
		p, ok := v.(map[string]any)
		if !ok || !mwClosed(p, mwOutboxPending) {
			return fail("pending")
		}
		e := reportPending{}
		var ok1, ok2, ok3, ok4, ok5 bool
		e.ReportID, ok1 = mwString(p["report_id"], uuidV4)
		e.ReportSeq, ok2 = mwInt(p["report_seq"])
		e.BodySHA256, ok3 = mwString(p["body_sha256"], mwHex64)
		e.Key.Major, ok4 = mwString(p["major"], mwHex64)
		e.Key.State, ok5 = mwString(p["state"], mwHex64)
		body, ok6 := p["body"].(string)
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
			return fail("pending")
		}
		e.Body = []byte(body)
		if err := checkReportEntry(e); err != nil {
			return reportState{}, err
		}
		s.Pending = &e
	}
	if v := m["last_ack"]; v != nil {
		a, ok := v.(map[string]any)
		if !ok || !mwClosed(a, ackMembers) {
			return fail("last_ack")
		}
		r := reportACKRecord{}
		var ok1, ok2, ok3 bool
		r.ReportID, ok1 = mwString(a["report_id"], uuidV4)
		r.ReportSeq, ok2 = mwInt(a["report_seq"])
		r.ReceivedAtMs, ok3 = mwParseTime(a["received_at"])
		r.Result, _ = a["result"].(string)
		r.Outcome, _ = a["outcome"].(string)
		if !ok1 || !ok2 || !ok3 || r.ReportSeq < 1 || (r.Result != "accepted" && r.Result != "duplicate") || r.Outcome != "applied" {
			return fail("last_ack")
		}
		// Formats 2 and 3: major, state and occurred_at are all set or all
		// null (null only for an acknowledgement carried over from format 1).
		if format != reportStateFormatV1 {
			switch set := a["major"] != nil; {
			case !set && a["state"] == nil && a["occurred_at"] == nil:
			case set && a["state"] != nil && a["occurred_at"] != nil:
				major, ok1 := mwString(a["major"], mwHex64)
				state, ok2 := mwString(a["state"], mwHex64)
				at, ok3 := mwParseTime(a["occurred_at"])
				if !ok1 || !ok2 || !ok3 {
					return fail("last_ack.key")
				}
				r.Key = &monitoringKey{Major: major, State: state}
				r.OccurredAtMs = &at
			default:
				return fail("last_ack.key")
			}
		}
		s.LastACK = &r
	}
	if v := m["intervention"]; v != nil {
		iv, ok := v.(map[string]any)
		if !ok || !mwClosed(iv, mwOutboxIntervention) {
			return fail("intervention")
		}
		r := reportIntervention{}
		var ok1, ok2 bool
		r.Code, _ = iv["code"].(string)
		r.ReportID, ok1 = mwString(iv["report_id"], uuidV4)
		r.ReportSeq, ok2 = mwInt(iv["report_seq"])
		if !ok1 || !ok2 || !hmContains(mwOutboxInterventions, r.Code) {
			return fail("intervention")
		}
		if (iv["received_at"] != nil) != (r.Code == reportInterventionStale) {
			return fail("intervention.received_at")
		}
		if iv["received_at"] != nil {
			at, ok := mwParseTime(iv["received_at"])
			if !ok {
				return fail("intervention.received_at")
			}
			r.ReceivedAtMs = &at
		}
		s.Intervention = &r
	}
	if v := m["retry"]; v != nil {
		r, err := decodeReportRetry(v)
		if err != nil {
			return reportState{}, err
		}
		s.Retry = r
	}
	if err := checkReportInvariants(s); err != nil {
		return reportState{}, err
	}
	return s, nil
}

// decodeReportRetry decodes a non-null retry member under the closed
// format-3 schema. The relations to the head are checked by
// checkReportInvariants.
func decodeReportRetry(v any) (*reportRetry, error) {
	fail := func(code string) (*reportRetry, error) {
		return nil, errors.New("monitoring report state: " + code)
	}
	m, ok := v.(map[string]any)
	if !ok || !mwClosed(m, mwOutboxRetry) {
		return fail("retry")
	}
	r := reportRetry{}
	var ok1, ok2, ok3, ok4, ok5 bool
	r.Code, _ = m["code"].(string)
	r.ReportID, ok1 = mwString(m["report_id"], uuidV4)
	r.ReportSeq, ok2 = mwInt(m["report_seq"])
	r.BodySHA256, ok3 = mwString(m["body_sha256"], mwHex64)
	r.Sends, ok4 = mwInt(m["sends"])
	r.Continuations, ok5 = mwInt(m["continuations"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !hmContains(mwOutboxRetryCodes, r.Code) {
		return fail("retry")
	}
	if av := m["authorization"]; av != nil {
		a, ok := av.(map[string]any)
		if !ok || !mwClosed(a, mwOutboxAuthorization) {
			return fail("retry.authorization")
		}
		auth := reportRetryAuthorization{}
		var ok1, ok2, ok3, ok4, ok5, ok6, ok7 bool
		auth.Seq, ok1 = mwInt(a["seq"])
		auth.Reason, ok2 = a["reason"].(string)
		auth.AtLocal, ok3 = a["at_local"].(string)
		auth.ReportID, ok4 = mwString(a["report_id"], uuidV4)
		auth.ReportSeq, ok5 = mwInt(a["report_seq"])
		auth.BodySHA256, ok6 = mwString(a["body_sha256"], mwHex64)
		auth.PeerUID, ok7 = mwInt(a["peer_uid"])
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 {
			return fail("retry.authorization")
		}
		if checkReportRetryReason(auth.Reason) != nil || checkReportRetryAtLocal(auth.AtLocal) != nil || auth.PeerUID != 0 {
			return fail("retry.authorization")
		}
		r.Authorization = &auth
	}
	return &r, nil
}

// checkReportRetryReason: nonblank valid UTF-8 of at most 256 bytes without
// control characters.
func checkReportRetryReason(reason string) error {
	if len(reason) == 0 || len(reason) > reportRetryReasonMax || !utf8.ValidString(reason) || strings.TrimSpace(reason) == "" {
		return errReportRetryAuthorization
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return errReportRetryAuthorization
		}
	}
	return nil
}

// checkReportRetryAtLocal: an RFC 3339 date-time with a numeric offset or Z
// that names a real instant. It is informational and never compared.
// time.Parse accepts offset hour 24 and minute 60, so the offset is bounded
// here to RFC 3339 time-numoffset (hour 00-23, minute 00-59).
func checkReportRetryAtLocal(at string) error {
	if len(at) > reportRetryAtLocalMax || !reportRetryAtLocal.MatchString(at) {
		return errReportRetryAuthorization
	}
	if at[len(at)-1] != 'Z' { // the pattern fixed the offset as [+-]hh:mm
		if hh, mm := at[len(at)-5:len(at)-3], at[len(at)-2:]; hh > "23" || mm > "59" {
			return errReportRetryAuthorization
		}
	}
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil {
		return errReportRetryAuthorization
	}
	return nil
}

// checkReportEntry: the body passes the Center's parse rules in canonical
// form, carries the entry's identity, and matches its digest and key.
func checkReportEntry(e reportPending) error {
	fail := func(code string) error { return errors.New("monitoring report state: pending." + code) }
	if e.ReportSeq < 1 {
		return fail("report_seq")
	}
	if err := checkMonitoringReportBody(e.Body); err != nil {
		return fail("body: " + err.Error())
	}
	m, _ := mwDecode(e.Body, monitoringReportDepth)
	if !bytes.Equal(mwCanonical(m), e.Body) {
		return fail("body_not_canonical")
	}
	if m["report_id"] != e.ReportID {
		return fail("body_report_id")
	}
	if seq, _ := mwInt(m["report_seq"]); seq != e.ReportSeq {
		return fail("body_report_seq")
	}
	if mwDigest(e.Body) != e.BodySHA256 {
		return fail("body_sha256")
	}
	if reportBodyKey(m) != e.Key {
		return fail("key")
	}
	return nil
}

// reportBodyKey computes monitoringReportKey from a decoded, checked body.
func reportBodyKey(m map[string]any) monitoringKey {
	var errorCode any
	if e, ok := m["error"].(map[string]any); ok {
		errorCode = e["code"]
	}
	major := map[string]any{
		"config_seq":      m["config_seq"],
		"document_sha256": m["document_sha256"],
		"result":          m["result"],
		"error_code":      errorCode,
		"running_seq":     m["running_seq"],
		"running_sha256":  m["running_sha256"],
		"capabilities":    m["capabilities"],
	}
	items := append([]any(nil), m["items"].([]any)...)
	sort.Slice(items, func(i, j int) bool {
		return items[i].(map[string]any)["id"].(string) < items[j].(map[string]any)["id"].(string)
	})
	return monitoringKey{Major: mwDigest(mwCanonical(major)), State: mwDigest(mwCanonical(items))}
}

func checkReportInvariants(s reportState) error {
	fail := func(code string) error { return errors.New("monitoring report state: invariant " + code) }
	p, a, iv := s.Pending, s.LastACK, s.Intervention
	switch {
	case s.ReportSeq == 0:
		if p != nil || a != nil || iv != nil {
			return fail("empty")
		}
	case p != nil:
		if p.ReportSeq != s.ReportSeq {
			return fail("pending_seq")
		}
		if s.ReportSeq == 1 && a != nil {
			return fail("first_ack")
		}
		if s.ReportSeq > 1 && (a == nil || a.ReportSeq != s.ReportSeq-1 || a.ReportID == p.ReportID) {
			return fail("previous_ack")
		}
	default:
		if a == nil || a.ReportSeq != s.ReportSeq || iv != nil {
			return fail("acknowledged")
		}
	}
	if iv != nil && (p == nil || iv.ReportID != p.ReportID || iv.ReportSeq != p.ReportSeq) {
		return fail("intervention_head")
	}
	// F12-S4H2A: the retry ledger belongs to exactly the head (it may stay
	// with an intervention of that head as evidence).
	if r := s.Retry; r != nil {
		if p == nil || r.ReportID != p.ReportID || r.ReportSeq != p.ReportSeq || r.BodySHA256 != p.BodySHA256 {
			return fail("retry_head")
		}
		if !hmContains(mwOutboxRetryCodes, r.Code) {
			return fail("retry_code")
		}
		if r.Sends < 0 || r.Sends > reportRetryBudget {
			return fail("retry_sends")
		}
		if r.Continuations < 0 || r.Continuations > reportRetryMaxContinuations || (r.Continuations == 0) != (r.Authorization == nil) {
			return fail("retry_continuations")
		}
		if r.Sends == 0 && r.Authorization == nil {
			return fail("retry_unauthorized")
		}
		if a := r.Authorization; a != nil {
			if a.Seq != r.Continuations || a.ReportID != p.ReportID || a.ReportSeq != p.ReportSeq || a.BodySHA256 != p.BodySHA256 || a.PeerUID != 0 {
				return fail("retry_authorization")
			}
			if checkReportRetryReason(a.Reason) != nil || checkReportRetryAtLocal(a.AtLocal) != nil {
				return fail("retry_authorization")
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Files

func (o *reportOutbox) hook(point string) error {
	if o.fault != nil {
		return o.fault(point)
	}
	return nil
}

// writeTemp writes data to a new private temporary file of the directory and
// syncs it. On error the temporary file is removed.
func (o *reportOutbox) writeTemp(data []byte) (string, error) {
	tmp := randomName()
	f, err := o.dir.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		f.Close()
		syscall.Unlinkat(int(o.dir.f.Fd()), tmp)
		return "", err
	}
	if err = o.hook("write"); err != nil {
		return fail(err)
	}
	if _, err = f.Write(data); err != nil {
		return fail(err)
	}
	if err = o.hook("sync"); err != nil {
		return fail(err)
	}
	if err = f.Sync(); err != nil {
		return fail(err)
	}
	if err = f.Close(); err != nil {
		syscall.Unlinkat(int(o.dir.f.Fd()), tmp)
		return "", err
	}
	return tmp, nil
}

// commit replaces the state file with next. An error before renameat leaves
// the old file and memory unchanged. From renameat on, an error makes the
// outcome uncertain: the handle becomes invalid, nothing is adopted or
// restored, and the temporary file (if any) is left as evidence. Nothing here
// recovers from it; a reopen after a real uncertain outcome is gate G-U.
func (o *reportOutbox) commit(next reportState) error {
	data, err := encodeReportState(next)
	if err != nil {
		return err
	}
	tmp, err := o.writeTemp(data)
	if err != nil {
		return err
	}
	if err = o.hook("rename"); err != nil {
		syscall.Unlinkat(int(o.dir.f.Fd()), tmp)
		return err
	}
	if err = syscall.Renameat(int(o.dir.f.Fd()), tmp, int(o.dir.f.Fd()), o.name); err != nil {
		return o.uncertain(err)
	}
	if err = o.hook("dirsync"); err != nil {
		return o.uncertain(err)
	}
	if err = o.dir.f.Sync(); err != nil {
		return o.uncertain(err)
	}
	o.st = next
	return nil
}

func (o *reportOutbox) uncertain(err error) error {
	o.invalid = fmt.Errorf("%w: %v", errReportUncertain, err)
	return o.invalid
}

func linkat(olddirfd int, oldpath string, newdirfd int, newpath string) error {
	from, err := syscall.BytePtrFromString(oldpath)
	if err != nil {
		return err
	}
	to, err := syscall.BytePtrFromString(newpath)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall6(syscall.SYS_LINKAT, uintptr(olddirfd), uintptr(unsafe.Pointer(from)), uintptr(newdirfd), uintptr(unsafe.Pointer(to)), 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func lockReportState(d *managedDir, name string, b reportOutboxBinding) (*reportOutbox, error) {
	if err := checkReportStateName(name); err != nil {
		return nil, err
	}
	if err := checkReportBinding(b); err != nil {
		return nil, err
	}
	l, err := d.lock(name + ".lock")
	if err != nil {
		return nil, err
	}
	return &reportOutbox{dir: d, name: name, lock: l}, nil
}

// createReportOutbox creates new empty state (report_seq 0) and returns it
// open. It refuses any existing entry under name (also a symlink, a corrupt
// or foreign file, or one created concurrently) and never replaces it: the
// file is published with linkat, which fails if the name exists. It is not
// evidence that the registration never had report state before.
func createReportOutbox(d *managedDir, name string, b reportOutboxBinding) (*reportOutbox, error) {
	return createReportOutboxHooked(d, name, b, nil)
}

func createReportOutboxHooked(d *managedDir, name string, b reportOutboxBinding, fault func(string) error) (*reportOutbox, error) {
	o, err := lockReportState(d, name, b)
	if err != nil {
		return nil, err
	}
	o.fault = fault
	st := reportState{Binding: b}
	data, err := encodeReportState(st)
	if err != nil {
		o.lock.Close()
		return nil, err
	}
	tmp, err := o.writeTemp(data)
	if err != nil {
		o.lock.Close()
		return nil, err
	}
	fd := int(d.f.Fd())
	if err = o.hook("link"); err != nil {
		syscall.Unlinkat(fd, tmp)
		o.lock.Close()
		return nil, err
	}
	if err = linkat(fd, tmp, fd, name); err != nil {
		syscall.Unlinkat(fd, tmp)
		o.lock.Close()
		if errors.Is(err, syscall.EEXIST) {
			return nil, errReportStateExists
		}
		// A failed link publishes nothing; still refuse to guess.
		return nil, fmt.Errorf("%w: %v", errReportUncertain, err)
	}
	// From here the name may be visible: any error is uncertain and no
	// handle is returned. A later open reads only the actual file; whether
	// production may reopen after an uncertain outcome is not decided here
	// (G-U). Until the temporary name is removed the file has two links,
	// which open refuses; a stop in that window is fail closed and nothing
	// here recovers it.
	if err = o.hook("unlink"); err == nil {
		err = syscall.Unlinkat(fd, tmp)
	}
	if err == nil {
		if err = o.hook("dirsync"); err == nil {
			err = d.f.Sync()
		}
	}
	if err != nil {
		o.lock.Close()
		return nil, fmt.Errorf("%w: %v", errReportUncertain, err)
	}
	o.st = st
	return o, nil
}

// openReportOutbox opens existing state. Absent state is errReportStateMissing
// and nothing is created (apart from the lock file). The file must be a
// private regular file of the directory owner with one link; it is synced
// with its directory before use, so what is returned is durable.
func openReportOutbox(d *managedDir, name string, b reportOutboxBinding) (*reportOutbox, error) {
	o, err := lockReportState(d, name, b)
	if err != nil {
		return nil, err
	}
	st, err := readReportState(d, name, b)
	if err != nil {
		o.lock.Close()
		return nil, err
	}
	o.st = st
	return o, nil
}

func readReportState(d *managedDir, name string, b reportOutboxBinding) (reportState, error) {
	f, err := d.open(name, syscall.O_RDONLY, 0)
	if errors.Is(err, syscall.ENOENT) {
		return reportState{}, errReportStateMissing
	}
	if err != nil {
		return reportState{}, fmt.Errorf("monitoring report state: %w", err)
	}
	defer f.Close()
	var info syscall.Stat_t
	if err = syscall.Fstat(int(f.Fd()), &info); err != nil {
		return reportState{}, err
	}
	if info.Mode&0077 != 0 {
		return reportState{}, errors.New("monitoring report state: file not private")
	}
	data, err := io.ReadAll(io.LimitReader(f, reportStateMax+1))
	if err != nil {
		return reportState{}, err
	}
	if err = f.Sync(); err != nil {
		return reportState{}, err
	}
	if err = d.f.Sync(); err != nil {
		return reportState{}, err
	}
	return decodeReportState(data, b)
}

// Close releases the storage lock. The handle cannot be used afterwards.
func (o *reportOutbox) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	o.closed = true
	return o.lock.Close()
}

// ---------------------------------------------------------------------------
// Operations

func (o *reportOutbox) usable() error {
	if o.closed {
		return errors.New("monitoring report outbox: closed")
	}
	if o.invalid != nil {
		return fmt.Errorf("%w: %v", errReportHandleInvalid, o.invalid)
	}
	return nil
}

// Reserve builds a report from s with the next report_seq and a fresh
// report_id and persists it as the only pending report. The report is
// returned only after the commit is durable. A full slot is never replaced.
func (o *reportOutbox) Reserve(s monitoringStatement, occurredAtMs int64) (reportPending, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.usable(); err != nil {
		return reportPending{}, err
	}
	if o.st.Intervention != nil {
		return reportPending{}, errReportIntervention
	}
	if o.st.Pending != nil {
		return reportPending{}, errReportBusy
	}
	if o.st.ReportSeq >= maxInt53 {
		return reportPending{}, errReportSeqExhausted
	}
	newID := newUUIDv4
	if o.newID != nil {
		newID = o.newID
	}
	id, err := newID()
	if err != nil {
		return reportPending{}, err
	}
	if !uuidV4.MatchString(id) || (o.st.LastACK != nil && o.st.LastACK.ReportID == id) {
		return reportPending{}, errors.New("monitoring report outbox: report_id not fresh")
	}
	key, err := monitoringReportKey(s)
	if err != nil {
		return reportPending{}, err
	}
	seq := o.st.ReportSeq + 1
	body, err := buildMonitoringReport(monitoringReport{ReportID: id, ReportSeq: seq, OccurredAtMs: occurredAtMs, monitoringStatement: s})
	if err != nil {
		return reportPending{}, err
	}
	entry := reportPending{ReportID: id, ReportSeq: seq, Body: body, BodySHA256: mwDigest(body), Key: key}
	next := o.st
	next.ReportSeq = seq
	next.Pending = &entry
	if err = o.commit(next); err != nil {
		return reportPending{}, err
	}
	return entry.clone(), nil
}

// Pending returns a copy of the pending report that may be sent, or false
// when the slot is empty. It is refused while intervention is required.
func (o *reportOutbox) Pending() (reportPending, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.usable(); err != nil {
		return reportPending{}, false, err
	}
	if o.st.Intervention != nil {
		return reportPending{}, false, errReportIntervention
	}
	if o.st.Pending == nil {
		return reportPending{}, false, nil
	}
	return o.st.Pending.clone(), true, nil
}

// Status returns copies of the state for display and evidence. It never
// makes a report sendable.
func (o *reportOutbox) Status() (reportOutboxStatus, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.usable(); err != nil {
		return reportOutboxStatus{}, err
	}
	st := reportOutboxStatus{ReportSeq: o.st.ReportSeq}
	if p := o.st.Pending; p != nil {
		c := p.clone()
		st.Pending = &c
	}
	if a := o.st.LastACK; a != nil {
		c := a.clone()
		st.LastACK = &c
	}
	if i := o.st.Intervention; i != nil {
		c := *i
		if i.ReceivedAtMs != nil {
			at := *i.ReceivedAtMs
			c.ReceivedAtMs = &at
		}
		st.Intervention = &c
	}
	if r := o.st.Retry; r != nil {
		c := r.clone()
		st.Retry = &c
	}
	return st, nil
}

// reportHeadFacts returns the key and occurred_at of a head entry after
// checking the entry again against its exact body.
func reportHeadFacts(p reportPending) (monitoringKey, int64, error) {
	if err := checkReportEntry(p); err != nil {
		return monitoringKey{}, 0, err
	}
	m, _ := mwDecode(p.Body, monitoringReportDepth)
	at, ok := mwParseTime(m["occurred_at"])
	if !ok {
		return monitoringKey{}, 0, errors.New("monitoring report state: pending.occurred_at")
	}
	return p.Key, at, nil
}

// ApplyACK applies a Center acknowledgement body to the pending report.
// Only an acknowledgement of exactly the head is used: applied (accepted or
// duplicate) dequeues it and keeps the head's key and occurred_at with the
// acknowledgement, stale keeps it and persists an intervention. With an
// empty slot, an exact repeat of the last acknowledgement changes nothing
// (reportACKRepeated); any other body is refused. A refused body never
// changes the state.
//
// F12-S4H2A: the dequeue removes the retry ledger of the head in the same
// commit; a stale acknowledgement keeps it with the intervention.
func (o *reportOutbox) ApplyACK(body []byte) (reportACKEffect, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.usable(); err != nil {
		return reportACKNone, err
	}
	if o.st.Intervention != nil {
		return reportACKNone, errReportIntervention
	}
	head := o.st.Pending
	if head == nil {
		last := o.st.LastACK
		if last == nil {
			return reportACKNone, errReportNoPending
		}
		ack, err := parseMonitoringACK(body, last.ReportID, last.ReportSeq)
		if err != nil || ack.Outcome != last.Outcome || ack.ReceivedAtMs != last.ReceivedAtMs {
			return reportACKNone, errReportNoPending
		}
		return reportACKRepeated, nil
	}
	ack, err := parseMonitoringACK(body, head.ReportID, head.ReportSeq)
	if err != nil {
		return reportACKNone, err
	}
	next := o.st
	if ack.Outcome == "stale" {
		at := ack.ReceivedAtMs
		next.Intervention = &reportIntervention{Code: reportInterventionStale, ReportID: head.ReportID, ReportSeq: head.ReportSeq, ReceivedAtMs: &at}
		if err = o.commit(next); err != nil {
			return reportACKNone, err
		}
		return reportACKIntervention, errReportIntervention
	}
	result := "accepted"
	if ack.Duplicate {
		result = "duplicate"
	}
	// The key and time come from the stored head, never from the ACK.
	key, occurred, err := reportHeadFacts(*head)
	if err != nil {
		return reportACKNone, err
	}
	next.Pending = nil
	next.Retry = nil
	next.LastACK = &reportACKRecord{ReportID: head.ReportID, ReportSeq: head.ReportSeq, Result: result, Outcome: ack.Outcome, ReceivedAtMs: ack.ReceivedAtMs,
		Key: &key, OccurredAtMs: &occurred}
	if err = o.commit(next); err != nil {
		return reportACKNone, err
	}
	return reportACKDequeued, nil
}

// ---------------------------------------------------------------------------
// Refusals of a sent report (F12-S4F4)

// reportSentHead identifies the exact report one request carried: the
// enrolled binding and the report_id, report_seq and body digest of the
// pending report whose bytes were sent. The caller copies it with
// reportSentHeadOf when it sends the request and keeps it with that request;
// it is never looked up when the answer arrives. It holds values only, so
// nothing the caller changes later alters it. It is a correlation value, not
// a credential: holding one authorizes nothing.
type reportSentHead struct {
	DeviceID       string
	RegistrationID string
	ReportID       string
	ReportSeq      int64
	BodySHA256     string
}

// reportSentHeadOf returns the sent-report context of p, a pending report
// returned by Pending of an outbox opened with binding b, for a request whose
// body is exactly p.Body. The digest is computed from p.Body; an entry whose
// body does not carry its own identity, digest and key is refused. It is
// pure: it reads no state, sends nothing and grants nothing.
func reportSentHeadOf(b reportOutboxBinding, p reportPending) (reportSentHead, error) {
	if err := checkReportBinding(b); err != nil {
		return reportSentHead{}, err
	}
	if err := checkReportEntry(p); err != nil {
		return reportSentHead{}, err
	}
	return reportSentHead{DeviceID: b.DeviceID, RegistrationID: b.RegistrationID, ReportID: p.ReportID, ReportSeq: p.ReportSeq, BodySHA256: mwDigest(p.Body)}, nil
}

func (h reportSentHead) check() error {
	if checkReportBinding(reportOutboxBinding{h.DeviceID, h.RegistrationID}) != nil || !uuidV4.MatchString(h.ReportID) ||
		h.ReportSeq < 1 || h.ReportSeq > maxInt53 || !mwHex64.MatchString(h.BodySHA256) {
		return errReportSentHeadInvalid
	}
	return nil
}

// ApplyRefusal applies a Center refusal code to the report identified by
// sent, which must be the context of the request the refusal answered.
// Under the same lock as the decision and its commit, sent must name this
// outbox's binding and the current pending report (report_id, report_seq
// and body digest); otherwise nothing changes: an invalid context is
// errReportSentHeadInvalid, another binding or another report
// errReportNotSentHead (for example a late refusal of a report that was
// acknowledged and followed by a newer one), an empty slot
// errReportNoPending. For the matching head, capacity exhaustion keeps it
// unchanged without a write; report_conflict and report_seq_conflict persist
// an intervention with the head kept (an existing retry ledger stays as
// evidence). Other codes are not modeled here and change nothing.
//
// F12-S4H2A: the binding refusals unknown_config, config_digest_mismatch and
// unknown_item keep the head and return errReportRetryWait once recorded.
// Without a retry ledger the refused request opens the episode: the ledger
// is committed with sends 1 (that request), no continuation and no
// authorization. With a ledger only its code is replaced (no write when the
// code is the same); sends is never changed here, because the request was
// already counted by ReserveSend before it was sent.
//
// Caller contract: the future transport must bind each answer to the
// request it sent (one request, one answer, one context) and pass a code
// only for a strict HTTP 409 refusal of that request. This function does not
// authenticate the answer, check its status or shape, or authorize any
// recovery of an intervention.
func (o *reportOutbox) ApplyRefusal(sent reportSentHead, code string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.usable(); err != nil {
		return err
	}
	if err := sent.check(); err != nil {
		return err
	}
	if sent.DeviceID != o.st.Binding.DeviceID || sent.RegistrationID != o.st.Binding.RegistrationID {
		return errReportNotSentHead
	}
	if o.st.Intervention != nil {
		return errReportIntervention
	}
	head := o.st.Pending
	if head == nil {
		return errReportNoPending
	}
	if sent.ReportID != head.ReportID || sent.ReportSeq != head.ReportSeq || sent.BodySHA256 != head.BodySHA256 {
		return errReportNotSentHead
	}
	switch code {
	case reportRefusalCapacityExhausted:
		return nil
	case reportInterventionConflict, reportInterventionSeqConflict:
		// Fault point between the decision and its commit; mu stays held.
		if err := o.hook("refusal"); err != nil {
			return err
		}
		next := o.st
		next.Intervention = &reportIntervention{Code: code, ReportID: head.ReportID, ReportSeq: head.ReportSeq}
		if err := o.commit(next); err != nil {
			return err
		}
		return errReportIntervention
	case reportRetryUnknownConfig, reportRetryConfigDigestMismatch, reportRetryUnknownItem:
		var r reportRetry
		if cur := o.st.Retry; cur != nil {
			if cur.Code == code {
				return errReportRetryWait
			}
			r = cur.clone()
			r.Code = code
		} else {
			r = reportRetry{Code: code, ReportID: head.ReportID, ReportSeq: head.ReportSeq, BodySHA256: head.BodySHA256, Sends: 1}
		}
		if err := o.hook("refusal"); err != nil {
			return err
		}
		next := o.st
		next.Retry = &r
		if err := o.commit(next); err != nil {
			return err
		}
		return errReportRetryWait
	default:
		return errors.New("monitoring report outbox: refusal not modeled")
	}
}

// ---------------------------------------------------------------------------
// Bounded retry of the exact head (F12-S4H2A)

// sentIsHead checks sent against the binding, the intervention and the
// current head, in that order, under mu. It changes nothing.
func (o *reportOutbox) sentIsHead(sent reportSentHead) error {
	if err := sent.check(); err != nil {
		return err
	}
	if sent.DeviceID != o.st.Binding.DeviceID || sent.RegistrationID != o.st.Binding.RegistrationID {
		return errReportNotSentHead
	}
	if o.st.Intervention != nil {
		return errReportIntervention
	}
	head := o.st.Pending
	if head == nil {
		return errReportNoPending
	}
	if sent.ReportID != head.ReportID || sent.ReportSeq != head.ReportSeq || sent.BodySHA256 != head.BodySHA256 {
		return errReportNotSentHead
	}
	return nil
}

// ReserveSend accounts one request that is about to carry the head named by
// sent, before it is sent. Without a retry ledger (no binding refusal of
// this head recorded) nothing is written and 0 is returned: such requests
// are not budgeted. With a ledger, an exhausted budget is
// errReportRetryExhausted with no write; otherwise sends+1 is committed and
// returned, and the caller may send only after that commit returned. An
// intervention, an empty slot or another head refuse with no write. A
// commit error follows the ordinary rules (before the rename: certain, no
// change; from the rename on: uncertain, handle invalid).
func (o *reportOutbox) ReserveSend(sent reportSentHead) (int64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.usable(); err != nil {
		return 0, err
	}
	if err := o.sentIsHead(sent); err != nil {
		return 0, err
	}
	cur := o.st.Retry
	if cur == nil {
		return 0, nil
	}
	if cur.exhausted() {
		return cur.Sends, errReportRetryExhausted
	}
	r := cur.clone()
	r.Sends++
	if err := o.hook("reserve_send"); err != nil {
		return 0, err
	}
	next := o.st
	next.Retry = &r
	if err := o.commit(next); err != nil {
		return 0, err
	}
	return r.Sends, nil
}

// ContinueRetry records one explicit operator continuation of an exhausted
// retry episode of exactly the head named by sent: in one commit sends
// becomes 0, continuations is incremented and the authorization record is
// replaced by {seq, reason, atLocal, head identity, peerUID}. reason must be
// nonblank valid UTF-8 of at most 256 bytes without control characters,
// atLocal an RFC 3339 time (informational) and peerUID 0; invalid values,
// another binding or head, an intervention, a missing or not exhausted
// ledger and an exhausted counter are refused before any write. It never
// changes the head, the binding, the sequence, the body or the refusal code,
// and it is meant only for the explicit operator path.
func (o *reportOutbox) ContinueRetry(sent reportSentHead, reason, atLocal string, peerUID int64) (reportRetry, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.usable(); err != nil {
		return reportRetry{}, err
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
	if err := o.sentIsHead(sent); err != nil {
		return reportRetry{}, err
	}
	cur := o.st.Retry
	if cur == nil || !cur.exhausted() {
		return reportRetry{}, errReportRetryNotExhausted
	}
	if cur.Continuations >= reportRetryMaxContinuations {
		return reportRetry{}, errReportRetryContinuations
	}
	r := cur.clone()
	r.Sends = 0
	r.Continuations++
	r.Authorization = &reportRetryAuthorization{Seq: r.Continuations, Reason: reason, AtLocal: atLocal,
		ReportID: sent.ReportID, ReportSeq: sent.ReportSeq, BodySHA256: sent.BodySHA256, PeerUID: peerUID}
	if err := o.hook("continue"); err != nil {
		return reportRetry{}, err
	}
	next := o.st
	next.Retry = &r
	if err := o.commit(next); err != nil {
		return reportRetry{}, err
	}
	return r.clone(), nil
}

// ---------------------------------------------------------------------------
// Report key comparison (F12-S4F3)

// reportKeyBasis names what compareReportKey compared against.
type reportKeyBasis string

const (
	reportKeyBasisNone         reportKeyBasis = "none"         // no report was ever reserved
	reportKeyBasisPending      reportKeyBasis = "pending"      // the pending head (not yet acknowledged)
	reportKeyBasisLastACK      reportKeyBasis = "last_ack"     // the last acknowledged report
	reportKeyBasisIntervention reportKeyBasis = "intervention" // nothing may be reserved or sent
)

type reportKeyDelta int

const (
	reportKeyUnknown   reportKeyDelta = iota // no comparable key: treat as different
	reportKeySame                            // major and state equal
	reportKeyStateOnly                       // major equal, state differs
	reportKeyMajor                           // major differs (state may too)
)

// compareReportKey compares desired, the key of a statement the caller might
// report, with the newest statement held by an outbox status: the pending
// head if there is one, else the last acknowledged report. desired must be
// the result of monitoringReportKey for that statement; a key that is not
// two lower-case SHA-256 hex digests is an error, as is such a key in st.
//
// It is a pure function of its arguments and only informs: it never
// reserves, sends, schedules, throttles or otherwise authorizes anything,
// and Reserve does not consult it. Same against a pending head means only
// that the head already says it, not that the Center has it. Unknown (no
// report yet, a format-1 acknowledgement without a key, or an intervention)
// must be treated as different. occurred_at is not compared.
func compareReportKey(st reportOutboxStatus, desired monitoringKey) (reportKeyBasis, reportKeyDelta, error) {
	valid := func(k monitoringKey) bool { return mwHex64.MatchString(k.Major) && mwHex64.MatchString(k.State) }
	if !valid(desired) {
		return reportKeyBasisNone, reportKeyUnknown, errors.New("monitoring report key: invalid desired key")
	}
	if st.Intervention != nil {
		return reportKeyBasisIntervention, reportKeyUnknown, nil
	}
	basis, held := reportKeyBasisNone, (*monitoringKey)(nil)
	switch {
	case st.Pending != nil:
		basis, held = reportKeyBasisPending, &st.Pending.Key
	case st.LastACK != nil:
		basis, held = reportKeyBasisLastACK, st.LastACK.Key
	}
	if held == nil {
		return basis, reportKeyUnknown, nil
	}
	if !valid(*held) {
		return basis, reportKeyUnknown, errors.New("monitoring report key: invalid " + string(basis) + " key")
	}
	switch {
	case held.Major != desired.Major:
		return basis, reportKeyMajor, nil
	case held.State != desired.State:
		return basis, reportKeyStateOnly, nil
	}
	return basis, reportKeySame, nil
}
