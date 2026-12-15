package client

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// Monitoring config-state reducer (F12-S4E2C): the pure state machine that
// turns the outcome of one monitoring-config fetch into the next persisted
// config state, and derives from that state what the runtime should be asked
// to run and what a later report could say about the highest trusted
// version (.AI-process/plans/F12-S4E2B-config-contract.md §3).
//
// Everything here is a function of its arguments: nothing is read from or
// written to disk, fetched, sent, reported, counted or started, and the
// clock is passed in. Since F12-S4H2D2 the supervisor tick reduces fetched
// answers and derives the report basis only when runtime capabilities are
// declared; since F12-S4H2D3 the managed runtime declares them and receives
// the instructions derived here (monitoring_runtime_linux.go), stop only in
// protocol 1 and also run in protocol 2 (F12-S4I3, monitoring_run_linux.go);
// decision_pending is never consumed (no instruction). Nothing here creates
// state on any device. A zero state built
// here is a value only: it is not evidence that the registration never had
// config state before (that proof is a later, unresolved step).

const (
	monitoringConfigStateFormat = 1
	monitoringConfigStateDepth  = 2 // {"high":{…}}

	// The state holds at most two document texts (high's and last_good's),
	// each shorter than a trusted answer (at most monitoringAnswerMax bytes),
	// plus fixed-form members of at most 433 bytes
	// (TestMonitoringConfigStateSizeBound), so every state reachable from
	// trusted answers fits.
	monitoringConfigStateMax = 2*monitoringAnswerMax + 512

	monitoringRefusalInactive    = "device_inactive"
	monitoringRefusalNotProvided = "not_provided"
)

// Effect classes of reduceMonitoringConfig.
const (
	monitoringClassSupported   = "trusted_supported"
	monitoringClassUnsupported = "trusted_unsupported"
	monitoringClassWithheld    = "withheld"
	monitoringClassSame        = "same"
	monitoringClassReplay      = "replay"
	monitoringClassConflict    = "conflict"
	monitoringClassUntrusted   = "untrusted"
	monitoringClassTransient   = "transient"
	monitoringClassRefused     = "refused"
)

// Instruction actions and stop reasons of deriveMonitoringInstruction.
const (
	monitoringActionRun     = "run"
	monitoringActionStop    = "stop"
	monitoringActionPending = "decision_pending" // Q-C1: no run/stop decision is made

	monitoringStopBlocked     = "blocked"
	monitoringStopNoConfig    = "no_config"
	monitoringStopWithheld    = "withheld"
	monitoringStopNoRuntime   = "no_runtime"
	monitoringStopUnsupported = "unsupported"
	monitoringStopDisabled    = "disabled"
	monitoringPendingQC1      = "q_c1"
)

// Report basis kinds and reasons of deriveMonitoringInstruction.
const (
	monitoringBasisNone             = "none"
	monitoringBasisWithheld         = "withheld"
	monitoringBasisUnavailable      = "unavailable"
	monitoringBasisAppliedCandidate = "applied_candidate"
	monitoringBasisRejected         = "rejected"

	monitoringBasisNoRuntime       = "no_runtime"
	monitoringBasisQC1             = "decision_pending_q_c1"
	monitoringBasisPendingAdoption = "pending_adoption"
)

var (
	mwConfigStateMembers = []string{"device_id", "format", "high", "last_good", "refusal", "registration_id"}
	mwConfigHighMembers  = []string{"document", "seq", "sha256", "withheld"}
	mwConfigGoodMembers  = []string{"document", "seq", "sha256"}
	mwConfigRefusals     = []string{monitoringRefusalInactive, monitoringRefusalNotProvided}
)

// monitoringConfigBinding is the enrolled device and registration a config
// state belongs to.
type monitoringConfigBinding struct {
	DeviceID       string
	RegistrationID string
}

// monitoringConfigHigh is the highest trusted pair in any form. Withheld is
// "" when the document was delivered. Document holds the exact canonical
// bytes of a delivered high only while they are not held by LastGood
// (invariant I5); otherwise it is nil.
type monitoringConfigHigh struct {
	Seq      int64
	SHA256   string
	Withheld string
	Document []byte
}

// monitoringConfigGood is the last trusted document that was supported when
// it was accepted, with its exact canonical bytes.
type monitoringConfigGood struct {
	Seq      int64
	SHA256   string
	Document []byte
}

// monitoringConfigState is the persisted config state. Refusal is "" for
// none. Only facts are stored: support is recomputed from the stored bytes
// and the current capabilities, never stored.
type monitoringConfigState struct {
	Binding  monitoringConfigBinding
	High     *monitoringConfigHigh
	LastGood *monitoringConfigGood
	Refusal  string
}

func (s monitoringConfigState) clone() monitoringConfigState {
	if s.High != nil {
		h := *s.High
		h.Document = mwCloneBytes(h.Document)
		s.High = &h
	}
	if s.LastGood != nil {
		g := *s.LastGood
		g.Document = mwCloneBytes(g.Document)
		s.LastGood = &g
	}
	return s
}

// mwCloneBytes keeps nil as nil (null) and copies everything else.
func mwCloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte{}, b...)
}

func sameMonitoringConfigState(a, b monitoringConfigState) bool {
	if a.Binding != b.Binding || a.Refusal != b.Refusal || (a.High == nil) != (b.High == nil) || (a.LastGood == nil) != (b.LastGood == nil) {
		return false
	}
	if h, k := a.High, b.High; h != nil {
		if h.Seq != k.Seq || h.SHA256 != k.SHA256 || h.Withheld != k.Withheld || (h.Document == nil) != (k.Document == nil) || !bytes.Equal(h.Document, k.Document) {
			return false
		}
	}
	if g, k := a.LastGood, b.LastGood; g != nil {
		if g.Seq != k.Seq || g.SHA256 != k.SHA256 || !bytes.Equal(g.Document, k.Document) {
			return false
		}
	}
	return true
}

// zeroMonitoringConfigState returns the state with no high, no last_good and
// no refusal for a valid binding. It is a pure value, not a claim about disk
// or Center history.
func zeroMonitoringConfigState(b monitoringConfigBinding) (monitoringConfigState, error) {
	s := monitoringConfigState{Binding: b}
	if err := checkMonitoringConfigState(s); err != nil {
		return monitoringConfigState{}, err
	}
	return s, nil
}

// ---------------------------------------------------------------------------
// Invariants and codec

// checkMonitoringConfigState checks every value and the invariants I1–I5.
func checkMonitoringConfigState(s monitoringConfigState) error {
	fail := func(code string) error { return errors.New("monitoring config state: " + code) }
	if !uuidAny.MatchString(s.Binding.DeviceID) || !uuidAny.MatchString(s.Binding.RegistrationID) {
		return fail("binding")
	}
	if s.Refusal != "" && !hmContains(mwConfigRefusals, s.Refusal) {
		return fail("refusal")
	}
	h, g := s.High, s.LastGood
	if h != nil {
		if h.Seq < 0 || h.Seq > maxInt53 || !mwHex64.MatchString(h.SHA256) {
			return fail("high")
		}
		if h.Withheld != "" && !hmContains(mwWithheld, h.Withheld) {
			return fail("high.withheld")
		}
	}
	if g != nil {
		if g.Seq < 0 || g.Seq > maxInt53 || !mwHex64.MatchString(g.SHA256) || g.Document == nil {
			return fail("last_good")
		}
		// I3
		if mwDigest(g.Document) != g.SHA256 {
			return fail("last_good.digest")
		}
		if checkMonitoringDocumentBinding(g.Document, g.Seq, s.Binding.DeviceID) != nil {
			return fail("last_good.document")
		}
		// I1, I2
		if h == nil || g.Seq > h.Seq {
			return fail("invariant last_good_after_high")
		}
		if g.Seq == h.Seq && g.SHA256 != h.SHA256 {
			return fail("invariant last_good_digest")
		}
	}
	if h != nil {
		// I5: a delivered high's bytes are held exactly once.
		heldByGood := g != nil && g.Seq == h.Seq && g.SHA256 == h.SHA256
		want := h.Withheld == "" && !heldByGood
		if (h.Document != nil) != want {
			return fail("invariant high_document")
		}
		if h.Document != nil {
			if mwDigest(h.Document) != h.SHA256 {
				return fail("high.digest")
			}
			if checkMonitoringDocumentBinding(h.Document, h.Seq, s.Binding.DeviceID) != nil {
				return fail("high.document")
			}
		}
	}
	return nil
}

func (s monitoringConfigState) wire() map[string]any {
	m := map[string]any{
		"device_id":       s.Binding.DeviceID,
		"format":          mwNumber(monitoringConfigStateFormat),
		"high":            nil,
		"last_good":       nil,
		"refusal":         nil,
		"registration_id": s.Binding.RegistrationID,
	}
	if s.Refusal != "" {
		m["refusal"] = s.Refusal
	}
	if h := s.High; h != nil {
		var withheld, document any
		if h.Withheld != "" {
			withheld = h.Withheld
		}
		if h.Document != nil {
			document = b64.EncodeToString(h.Document)
		}
		m["high"] = map[string]any{"document": document, "seq": mwNumber(h.Seq), "sha256": h.SHA256, "withheld": withheld}
	}
	if g := s.LastGood; g != nil {
		m["last_good"] = map[string]any{"document": b64.EncodeToString(g.Document), "seq": mwNumber(g.Seq), "sha256": g.SHA256}
	}
	return m
}

// encodeMonitoringConfigState returns the canonical (JCS) bytes of a valid
// state, after checking that they decode to the same state.
func encodeMonitoringConfigState(s monitoringConfigState) ([]byte, error) {
	if err := checkMonitoringConfigState(s); err != nil {
		return nil, err
	}
	m := s.wire()
	if !mwValidUTF8(m) {
		return nil, errors.New("monitoring config state: invalid UTF-8")
	}
	data := mwCanonical(m)
	if len(data) > monitoringConfigStateMax {
		return nil, errors.New("monitoring config state: encoded state too large")
	}
	back, err := decodeMonitoringConfigState(data, s.Binding)
	if err != nil || !sameMonitoringConfigState(back, s) {
		return nil, fmt.Errorf("monitoring config state: refusing to encode a state that does not round-trip: %v", err)
	}
	return data, nil
}

// decodeMonitoringConfigState accepts exactly the canonical bytes of a valid
// state bound to b: strict JSON, closed at every level, no null where a value
// is required, and every invariant.
func decodeMonitoringConfigState(data []byte, b monitoringConfigBinding) (monitoringConfigState, error) {
	fail := func(code string) (monitoringConfigState, error) {
		return monitoringConfigState{}, errors.New("monitoring config state: " + code)
	}
	if len(data) > monitoringConfigStateMax {
		return fail("size")
	}
	m, ok := mwDecode(data, monitoringConfigStateDepth)
	if !ok || !mwClosed(m, mwConfigStateMembers) {
		return fail("members")
	}
	if !mwValidUTF8(m) || !bytes.Equal(mwCanonical(m), data) {
		return fail("not_canonical")
	}
	if f, ok := mwInt(m["format"]); !ok || f != monitoringConfigStateFormat {
		return fail("format")
	}
	dev, ok1 := mwString(m["device_id"], uuidAny)
	reg, ok2 := mwString(m["registration_id"], uuidAny)
	if !ok1 || !ok2 {
		return fail("binding")
	}
	if dev != b.DeviceID || reg != b.RegistrationID {
		return fail("foreign")
	}
	s := monitoringConfigState{Binding: monitoringConfigBinding{dev, reg}}
	if v := m["refusal"]; v != nil {
		r, ok := v.(string)
		if !ok || !hmContains(mwConfigRefusals, r) {
			return fail("refusal")
		}
		s.Refusal = r
	}
	if v := m["high"]; v != nil {
		o, ok := v.(map[string]any)
		if !ok || !mwClosed(o, mwConfigHighMembers) {
			return fail("high")
		}
		h := monitoringConfigHigh{}
		var ok1, ok2 bool
		h.Seq, ok1 = mwInt(o["seq"])
		h.SHA256, ok2 = mwString(o["sha256"], mwHex64)
		if !ok1 || !ok2 {
			return fail("high")
		}
		if w := o["withheld"]; w != nil {
			r, ok := w.(string)
			if !ok || !hmContains(mwWithheld, r) {
				return fail("high.withheld")
			}
			h.Withheld = r
		}
		if d := o["document"]; d != nil {
			text, ok := d.(string)
			if !ok {
				return fail("high.document")
			}
			if h.Document, ok = mwBase64URL(text); !ok {
				return fail("high.document")
			}
		}
		s.High = &h
	}
	if v := m["last_good"]; v != nil {
		o, ok := v.(map[string]any)
		if !ok || !mwClosed(o, mwConfigGoodMembers) {
			return fail("last_good")
		}
		g := monitoringConfigGood{}
		var ok1, ok2 bool
		g.Seq, ok1 = mwInt(o["seq"])
		g.SHA256, ok2 = mwString(o["sha256"], mwHex64)
		text, ok3 := o["document"].(string)
		if !ok1 || !ok2 || !ok3 {
			return fail("last_good")
		}
		if g.Document, ok = mwBase64URL(text); !ok {
			return fail("last_good.document")
		}
		s.LastGood = &g
	}
	if err := checkMonitoringConfigState(s); err != nil {
		return monitoringConfigState{}, err
	}
	return s, nil
}

// ---------------------------------------------------------------------------
// Reducer

type monitoringFetchKind int

// The zero kind is invalid, so an unset outcome is refused.
const (
	monitoringFetchAnswer    monitoringFetchKind = iota + 1 // a 200 answer
	monitoringFetchTransient                                // transport, timeout, 5xx, any other unlisted non-200
	monitoringFetchRefused                                  // 403 device_inactive or 404 (not_provided)
)

// monitoringFetchOutcome is the outcome of one monitoring-config request.
// Body and Binding are set only for an answer, Code only for a refusal.
type monitoringFetchOutcome struct {
	Kind    monitoringFetchKind
	Body    []byte
	Binding monitoringBinding
	Code    string
}

// monitoringConfigEffect tells the caller what a reduction did. Changed
// means the next state differs and must be persisted before it is acted on.
// Code is the untrusted code, the unsupported code under the current
// capabilities, or the refusal code.
type monitoringConfigEffect struct {
	Changed bool
	Class   string
	Code    string
}

// reduceMonitoringConfig returns the next config state for one fetch
// outcome. An error means a caller fault (invalid state, capabilities or
// outcome, a foreign answer binding, an answer without capabilities, or an
// unset clock); the input state is then returned unchanged with no effect.
// The returned state never shares memory with st or in.
//
// Evaluation order: transient and refused outcomes; then an untrusted
// answer, a replay and a conflict, which all return the state unchanged,
// including a refusal; only a newer or same trusted answer changes high or
// last_good and clears a refusal.
func reduceMonitoringConfig(st monitoringConfigState, in monitoringFetchOutcome, caps *monitoringCapabilities, now time.Time) (monitoringConfigState, monitoringConfigEffect, error) {
	keep := st.clone()
	refuse := func(err error) (monitoringConfigState, monitoringConfigEffect, error) {
		return keep, monitoringConfigEffect{}, err
	}
	if err := checkMonitoringConfigState(st); err != nil {
		return refuse(err)
	}
	if caps != nil {
		if err := checkMonitoringCapabilities(*caps); err != nil {
			return refuse(err)
		}
	}
	switch in.Kind {
	case monitoringFetchAnswer:
		if in.Code != "" {
			return refuse(errors.New("monitoring config: answer with a refusal code"))
		}
		if in.Binding.DeviceID != st.Binding.DeviceID || in.Binding.RegistrationID != st.Binding.RegistrationID {
			return refuse(errors.New("monitoring config: answer binding is foreign to the state"))
		}
		if caps == nil {
			return refuse(errors.New("monitoring config: answer without runtime capabilities"))
		}
		if now.IsZero() {
			return refuse(errors.New("monitoring config: clock not set"))
		}
	case monitoringFetchTransient, monitoringFetchRefused:
		if in.Body != nil || in.Binding != (monitoringBinding{}) {
			return refuse(errors.New("monitoring config: body or binding without an answer"))
		}
		if in.Kind == monitoringFetchTransient && in.Code != "" {
			return refuse(errors.New("monitoring config: transient outcome with a code"))
		}
		if in.Kind == monitoringFetchRefused && !hmContains(mwConfigRefusals, in.Code) {
			return refuse(fmt.Errorf("monitoring config: unknown refusal code %q", in.Code))
		}
	default:
		return refuse(fmt.Errorf("monitoring config: unknown fetch kind %d", in.Kind))
	}

	// T1, T14
	if in.Kind == monitoringFetchTransient {
		return keep, monitoringConfigEffect{Class: monitoringClassTransient}, nil
	}
	if in.Kind == monitoringFetchRefused {
		next := st.clone()
		next.Refusal = in.Code
		return monitoringConfigFinish(st, next, monitoringClassRefused, in.Code)
	}

	// T2
	a, err := parseMonitoringAnswer(in.Body, in.Binding, now)
	if err != nil {
		var untrusted monitoringUntrusted
		if !errors.As(err, &untrusted) {
			return refuse(err)
		}
		return keep, monitoringConfigEffect{Class: monitoringClassUntrusted, Code: string(untrusted)}, nil
	}

	// T3, T4: unchanged, including a refusal.
	var high *monitoringHigh
	if st.High != nil {
		high = &monitoringHigh{Seq: st.High.Seq, SHA256: st.High.SHA256}
	}
	order := compareMonitoringHigh(high, a.ConfigSeq, a.DocumentSHA256)
	switch order {
	case monitoringReplay:
		return keep, monitoringConfigEffect{Class: monitoringClassReplay}, nil
	case monitoringConflict:
		return keep, monitoringConfigEffect{Class: monitoringClassConflict}, nil
	case monitoringNewer, monitoringSame:
	default:
		return refuse(fmt.Errorf("monitoring config: unknown order %d", order))
	}

	// T5–T13: the Center served its current version to this request.
	next := st.clone()
	next.Refusal = ""
	doc := mwCloneBytes(a.Document)
	classify := func() (string, error) {
		_, code, err := checkMonitoringDocument(doc, *caps)
		return code, err
	}
	pair := func(g *monitoringConfigGood) bool {
		return g != nil && g.Seq == a.ConfigSeq && g.SHA256 == a.DocumentSHA256
	}

	if order == monitoringNewer {
		next.High = &monitoringConfigHigh{Seq: a.ConfigSeq, SHA256: a.DocumentSHA256}
		if a.Withheld != "" { // T5
			next.High.Withheld = a.Withheld
			return monitoringConfigFinish(st, next, monitoringClassWithheld, "")
		}
		code, err := classify()
		if err != nil {
			return refuse(err)
		}
		if code == "" { // T6
			next.LastGood = &monitoringConfigGood{Seq: a.ConfigSeq, SHA256: a.DocumentSHA256, Document: doc}
			return monitoringConfigFinish(st, next, monitoringClassSupported, "")
		}
		next.High.Document = doc // T7: last_good kept
		return monitoringConfigFinish(st, next, monitoringClassUnsupported, code)
	}

	h := next.High
	if a.Withheld != "" {
		if h.Withheld == a.Withheld { // T8
			return monitoringConfigFinish(st, next, monitoringClassSame, "")
		}
		h.Withheld, h.Document = a.Withheld, nil // T9: last_good kept
		return monitoringConfigFinish(st, next, monitoringClassWithheld, "")
	}
	code, err := classify()
	if err != nil {
		return refuse(err)
	}
	class := monitoringClassSupported
	if code != "" {
		class = monitoringClassUnsupported
	}
	switch {
	case h.Withheld != "": // T10
		h.Withheld = ""
		switch {
		case pair(next.LastGood):
			// The bytes stay in last_good (I5), whatever the current support.
		case code == "":
			next.LastGood = &monitoringConfigGood{Seq: a.ConfigSeq, SHA256: a.DocumentSHA256, Document: doc}
		default:
			h.Document = doc
		}
		return monitoringConfigFinish(st, next, class, code)
	case pair(next.LastGood): // T11
		return monitoringConfigFinish(st, next, monitoringClassSame, "")
	case code == "": // T12
		next.LastGood = &monitoringConfigGood{Seq: a.ConfigSeq, SHA256: a.DocumentSHA256, Document: doc}
		h.Document = nil
		return monitoringConfigFinish(st, next, monitoringClassSupported, "")
	default: // T13
		return monitoringConfigFinish(st, next, monitoringClassUnsupported, code)
	}
}

// monitoringConfigFinish checks that next is encodable (always true for states reachable
// from trusted answers; defensive) and reports whether it changed.
func monitoringConfigFinish(st, next monitoringConfigState, class, code string) (monitoringConfigState, monitoringConfigEffect, error) {
	changed := !sameMonitoringConfigState(st, next)
	if changed {
		if _, err := encodeMonitoringConfigState(next); err != nil {
			return st.clone(), monitoringConfigEffect{}, err
		}
	}
	return next, monitoringConfigEffect{Changed: changed, Class: class, Code: code}, nil
}

// ---------------------------------------------------------------------------
// Derived instruction and report basis

// monitoringInstruction is the desired runtime content: run the last-good
// configuration, stop with a reason, or decision_pending when the answer
// depends on the unresolved Q-C1 decision. It authorizes nothing by itself.
type monitoringInstruction struct {
	Action string
	Reason string           // stop reason, or q_c1 for decision_pending
	Config monitoringConfig // run only
	Seq    int64            // run only
	SHA256 string           // run only
}

// monitoringReportBasis is what a later report could say about high (never
// about last_good). It is not a report and not a statement about what the
// runtime runs: applied_candidate only means high's bytes are supported
// under the current capabilities.
type monitoringReportBasis struct {
	Kind         string
	ConfigSeq    int64
	ConfigSHA256 string
	Code         string // rejected: the unsupported code under the current capabilities
	Reason       string // withheld reason or unavailable reason
}

// deriveMonitoringInstruction derives the instruction and the report basis
// from a valid state, the current capabilities (nil: no runtime declared)
// and the existing persistent broker block. Invalid state or capabilities
// are an error; they are never treated as supported or runnable.
func deriveMonitoringInstruction(st monitoringConfigState, caps *monitoringCapabilities, blocked bool) (monitoringInstruction, monitoringReportBasis, error) {
	if err := checkMonitoringConfigState(st); err != nil {
		return monitoringInstruction{}, monitoringReportBasis{}, err
	}
	if caps != nil {
		if err := checkMonitoringCapabilities(*caps); err != nil {
			return monitoringInstruction{}, monitoringReportBasis{}, err
		}
	}
	stop := func(reason string) monitoringInstruction {
		return monitoringInstruction{Action: monitoringActionStop, Reason: reason}
	}
	none := monitoringReportBasis{Kind: monitoringBasisNone}
	h, g := st.High, st.LastGood
	switch {
	case blocked:
		return stop(monitoringStopBlocked), none, nil
	case st.Refusal != "":
		return stop(st.Refusal), none, nil
	case h == nil:
		return stop(monitoringStopNoConfig), none, nil
	}
	about := func(kind string) monitoringReportBasis {
		return monitoringReportBasis{Kind: kind, ConfigSeq: h.Seq, ConfigSHA256: h.SHA256}
	}
	if h.Withheld != "" {
		b := about(monitoringBasisWithheld)
		b.Reason = h.Withheld
		return stop(monitoringStopWithheld), b, nil
	}
	if caps == nil {
		b := about(monitoringBasisUnavailable)
		b.Reason = monitoringBasisNoRuntime
		return stop(monitoringStopNoRuntime), b, nil
	}

	// High is delivered; by I5 its bytes are in exactly one place.
	highInGood := g != nil && g.Seq == h.Seq && g.SHA256 == h.SHA256
	highBytes := h.Document
	if highInGood {
		highBytes = g.Document
	}
	_, highCode, err := checkMonitoringDocument(highBytes, *caps)
	if err != nil {
		return monitoringInstruction{}, monitoringReportBasis{}, err
	}

	// Q-C1 gate: high's document is unsupported now and no enabled item is
	// proven. Whether such a document keeps the last good version running or
	// stops collection is an open Architect decision; nothing is chosen.
	if highCode != "" && !monitoringProvenEnabled(highBytes) {
		b := about(monitoringBasisUnavailable)
		b.Reason = monitoringBasisQC1
		return monitoringInstruction{Action: monitoringActionPending, Reason: monitoringPendingQC1}, b, nil
	}

	var basis monitoringReportBasis
	switch {
	case highCode != "":
		basis = about(monitoringBasisRejected)
		basis.Code = highCode
	case highInGood:
		basis = about(monitoringBasisAppliedCandidate)
	default: // supported now, not adopted yet (capabilities widened)
		basis = about(monitoringBasisUnavailable)
		basis.Reason = monitoringBasisPendingAdoption
	}

	if g == nil {
		return stop(monitoringStopNoConfig), basis, nil
	}
	cfg, code, err := checkMonitoringDocument(g.Document, *caps)
	if err != nil {
		return monitoringInstruction{}, monitoringReportBasis{}, err
	}
	if code != "" {
		return stop(monitoringStopUnsupported), basis, nil
	}
	enabled := false
	for _, it := range cfg.Items {
		enabled = enabled || it.Enabled
	}
	if !enabled {
		return stop(monitoringStopDisabled), basis, nil
	}
	return monitoringInstruction{Action: monitoringActionRun, Config: cfg, Seq: g.Seq, SHA256: g.SHA256}, basis, nil
}

// monitoringProvenEnabled reports whether the strict decode of a document
// has an items array with an object whose enabled member is JSON true.
// Anything else (no such item, empty or unreadable items) is not proven.
func monitoringProvenEnabled(raw []byte) bool {
	doc, ok := mwDecode(raw, monitoringDocDepth)
	if !ok {
		return false
	}
	items, ok := doc["items"].([]any)
	if !ok {
		return false
	}
	for _, v := range items {
		if item, ok := v.(map[string]any); ok && item["enabled"] == true {
			return true
		}
	}
	return false
}
