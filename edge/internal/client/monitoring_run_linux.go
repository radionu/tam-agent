//go:build linux

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// Trusted run instructions for the managed Linux runtime (F12-S4I3; design
// F12-S4D §2.3 and §3, owner decisions D2 and D7).
//
// Protocol negotiation. The stop-only exchange of F12-S4H2D3 is protocol 1:
// operation monitoring_runtime, exactly the stop-only capabilities, stop
// instructions only. It is unchanged in both directions, so an older
// runtime and an older supervisor keep working with a newer peer. Protocol 2
// is negotiated explicitly per supervisor process (broker health nonce): the
// runtime first sends monitoring_protocols, a frame of the legacy request
// shape (operation, nonce, generation, version, source_commit) that every
// supervisor decodes. An older supervisor answers "unknown operation" after
// its runtime peer check, and the runtime then uses protocol 1 for that
// nonce. A newer supervisor answers the protocols it supports (1 and 2)
// after the same peer and identity checks as a declaration. Any other
// failure leaves the protocol unknown: the runtime declares nothing and
// asks again later. A supervisor never answers protocol 1 frames with
// anything but protocol 1 members, and a runtime never sends a protocol 2
// frame before the supervisor has offered protocol 2.
//
// Protocol 2 (operation monitoring_runtime_v2) has the members of protocol 1
// with the runtime's actual capabilities (this runtime: format 1 and
// linux_host_metrics schema 1 with the groups cpu, memory, disk_io and
// volumes) and an acknowledgement {revision, digest, items} that also states
// the item and group states of what it runs. The answer member
// runtime_instruction is the instruction for exactly the declaring runtime:
// derived from the stored configuration state under that runtime's
// capabilities, the D5 block and a durable hold of the report cycle (both
// read at the publication itself, so a declaration after a completed block
// or hold is answered with its stop before the next tick), bound to
// the device, registration and the declaration's nonce and generation, with
// a revision that changes exactly when the content changes and a digest of
// the content. A run carries the exact canonical bytes of the trusted
// last-good document; every stop carries none.
//
// Runtime side. A valid run instruction is granted on the metrics gate and
// applied to the collector executor in one step (hostMetricsExecutor.
// authorize); a renewal of the same content keeps the schedules and
// collector baselines. A stop (including the D5 block and a hold), no
// instruction (decision_pending) and an invalid instruction stop the
// executor and revoke the gate. An explicit refusal of a declaration revokes
// the gate but keeps the executor's generation, so identical content after a
// supervisor restart resumes without new baselines; a failed call changes
// nothing and the authorization lapses after metricsAuthorizationTTL. A
// reply whose binding (nonce, generation) is not the runtime's current
// broker identity is never applied, and an observed identity change revokes
// the authorization before any negotiation. An acknowledgement that states
// active items is sent only while the gate holds the authorization of its
// revision, granted for the current identity, and the executor runs; after a
// refusal, lapse, revocation or identity change it is withdrawn (the
// declaration states no acknowledgement) and only the declaration after a
// valid apply of a fresh answer acknowledges again. Acknowledgements that
// state nothing active (stops, a run with no active group) are kept. Under
// protocol 1 the executor never runs.
//
// Supervisor side. A declaration is evidence only as in protocol 1 (verified
// runtime peer, nonce, generation, release, binding, rechecked at use). An
// acknowledgement of the current revision must carry item states that fit
// the instruction (no items for a stop; for a run only items of the running
// document, an enabled group may be active, every other group disabled),
// otherwise the declaration is refused and earlier evidence dropped. A
// report states a running version and items only from such an
// acknowledgement of exactly the current revision.

const (
	monitoringProtocolsOp = "monitoring_protocols"
	monitoringRuntimeV2Op = "monitoring_runtime_v2"

	// monitoringStopHeld: the report cycle is held (guard; recovery needs
	// Gate R). Protocol 2 only.
	monitoringStopHeld = "held"
)

// monitoringRuntimeStopReasonsV2 are the stop reasons of protocol 2.
var monitoringRuntimeStopReasonsV2 = append(slices.Clone(monitoringRuntimeStopReasons), monitoringStopHeld)

// isMonitoringRuntimeOp reports whether op is a runtime declaration.
func isMonitoringRuntimeOp(op string) bool {
	return op == monitoringRuntimeOp || op == monitoringRuntimeV2Op
}

// monitoringRuntimeCapabilities is what this runtime can run: configuration
// format 1 and linux_host_metrics schema 1 with every collector group.
func monitoringRuntimeCapabilities() monitoringCapabilities {
	return monitoringCapabilities{ConfigFormats: []int64{monitoringFormat}, ItemTypes: map[string]monitoringTypeCapabilities{
		monitoringItemType: {Schemas: []int64{monitoringItemSchema}, Groups: slices.Clone(mwParamGroups)},
	}}
}

func (c monitoringCapabilities) clone() monitoringCapabilities {
	out := monitoringCapabilities{ConfigFormats: slices.Clone(c.ConfigFormats), ItemTypes: map[string]monitoringTypeCapabilities{}}
	for name, t := range c.ItemTypes {
		out.ItemTypes[name] = monitoringTypeCapabilities{Schemas: slices.Clone(t.Schemas), Groups: slices.Clone(t.Groups)}
	}
	return out
}

func cloneReportItems(items []monitoringReportItem) []monitoringReportItem {
	if items == nil {
		return nil
	}
	out := make([]monitoringReportItem, len(items))
	for i, it := range items {
		out[i] = it
		out[i].Groups = map[string]monitoringGroupState{}
		for name, g := range it.Groups {
			out[i].Groups[name] = g
		}
	}
	return out
}

// parseRuntimeCapabilities accepts the capabilities a protocol 2 runtime may
// declare: valid under the Center's rules, configuration formats exactly
// [1], and either no item type (stop-only) or exactly linux_host_metrics
// with schemas [1] and a non-empty set of known groups (in the declared
// order). Anything else is refused: nothing is instructed for capabilities
// this supervisor does not know.
func parseRuntimeCapabilities(raw json.RawMessage) (monitoringCapabilities, error) {
	fail := errors.New("capabilities")
	m, ok := mwDecode(raw, 4)
	if !ok || mwCapabilities(m) != nil {
		return monitoringCapabilities{}, fail
	}
	formats := m["config_formats"].([]any)
	if f, ok := hmIntValue(formatsOne(formats)); !ok || f != monitoringFormat {
		return monitoringCapabilities{}, fail
	}
	caps := monitoringCapabilities{ConfigFormats: []int64{monitoringFormat}, ItemTypes: map[string]monitoringTypeCapabilities{}}
	types := m["item_types"].(map[string]any)
	switch len(types) {
	case 0:
	case 1:
		t, ok := types[monitoringItemType].(map[string]any)
		if !ok {
			return monitoringCapabilities{}, fail
		}
		schemas, groups := t["schemas"].([]any), t["groups"].([]any)
		if s, ok := hmIntValue(formatsOne(schemas)); !ok || s != monitoringItemSchema || len(groups) == 0 {
			return monitoringCapabilities{}, fail
		}
		tc := monitoringTypeCapabilities{Schemas: []int64{monitoringItemSchema}}
		for _, g := range groups {
			name := g.(string)
			if !hmContains(mwParamGroups, name) {
				return monitoringCapabilities{}, fail
			}
			tc.Groups = append(tc.Groups, name)
		}
		caps.ItemTypes[monitoringItemType] = tc
	default:
		return monitoringCapabilities{}, fail
	}
	// The value must be exactly what was declared (canonical comparison).
	if !bytes.Equal(mwCanonical(m), mwCanonical(caps.wire())) {
		return monitoringCapabilities{}, fail
	}
	return caps, nil
}

// formatsOne returns the only element of a one-element list, else nil.
func formatsOne(list []any) any {
	if len(list) != 1 {
		return nil
	}
	return list[0]
}

// parseReportItems converts decoded report items (checked by mwReportItems)
// into statement items.
func parseReportItems(list []any) ([]monitoringReportItem, error) {
	if len(list) > monitoringMaxItems {
		return nil, errors.New("items")
	}
	if err := mwReportItems(list); err != nil {
		return nil, err
	}
	out := make([]monitoringReportItem, 0, len(list))
	for _, v := range list {
		item := v.(map[string]any)
		it := monitoringReportItem{ID: item["id"].(string), Type: item["type"].(string), State: item["state"].(string), Groups: map[string]monitoringGroupState{}}
		for name, gv := range item["groups"].(map[string]any) {
			g := gv.(map[string]any)
			reason, _ := g["reason"].(string)
			it.Groups[name] = monitoringGroupState{State: g["state"].(string), Reason: reason}
		}
		out = append(out, it)
	}
	return out, nil
}

// parseRuntimeAppliedV2 decodes a protocol 2 acknowledgement: null, or
// exactly {revision, digest, items}.
func parseRuntimeAppliedV2(raw json.RawMessage) (*ipcRuntimeApplied, []monitoringReportItem, error) {
	fail := errors.New("applied")
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil, nil
	}
	if exactObject(raw, []string{"revision", "digest", "items"}) != nil {
		return nil, nil, fail
	}
	m, ok := mwDecode(raw, 5)
	if !ok {
		return nil, nil, fail
	}
	rev, okRev := mwString(m["revision"], uuidV4)
	dig, okDig := mwString(m["digest"], mwHex64)
	list, okList := m["items"].([]any)
	if !okRev || !okDig || !okList {
		return nil, nil, fail
	}
	items, err := parseReportItems(list)
	if err != nil {
		return nil, nil, fail
	}
	return &ipcRuntimeApplied{Revision: rev, Digest: dig}, items, nil
}

// runInstructionConfig returns the configuration of a run instruction's
// document under caps.
func runInstructionConfig(in ipcRuntimeInstruction, caps monitoringCapabilities) (monitoringConfig, error) {
	if in.Action != monitoringActionRun || in.document == nil {
		return monitoringConfig{}, errors.New("not a run instruction")
	}
	cfg, code, err := checkMonitoringDocument(in.document, caps)
	if err != nil || code != "" {
		return monitoringConfig{}, errors.New("run document not supported")
	}
	return cfg, nil
}

// checkRuntimeItems checks the item states stated with an acknowledgement
// of the run instruction in: each item is an item of the running document
// with its type, at most once; it names exactly the known groups; a group
// may be active only when the item is enabled and the group is on in its
// parameters, every other group is disabled; no reason is given; the item
// is active exactly when one of its groups is active. Nothing else can be
// claimed as running.
func checkRuntimeItems(items []monitoringReportItem, in ipcRuntimeInstruction, caps monitoringCapabilities) error {
	cfg, err := runInstructionConfig(in, caps)
	if err != nil {
		return err
	}
	fail := func(what string) error { return errors.New("monitoring item states: " + what) }
	seen := map[string]bool{}
	for _, it := range items {
		var doc *monitoringConfigItem
		for i := range cfg.Items {
			if cfg.Items[i].ID == it.ID {
				doc = &cfg.Items[i]
			}
		}
		if doc == nil || it.Type != doc.Type || seen[it.ID] {
			return fail("item")
		}
		seen[it.ID] = true
		if len(it.Groups) != len(mwParamGroups) {
			return fail("groups")
		}
		on := []bool{doc.Params.CPU, doc.Params.Memory, doc.Params.DiskIO, doc.Params.Volumes}
		active := false
		for i, name := range mwParamGroups {
			g, ok := it.Groups[name]
			if !ok || g.Reason != "" {
				return fail("groups")
			}
			switch {
			case g.State == "active" && doc.Enabled && on[i]:
				active = true
			case g.State == "disabled":
			default:
				return fail("group state")
			}
		}
		if want := map[bool]string{true: "active", false: "disabled"}[active]; it.State != want {
			return fail("item state")
		}
	}
	return nil
}

// runtimeRunItems states what the executor runs for cfg: per item of the
// document, the groups on in its parameters are active when the schedule of
// their shape runs (fast: cpu, memory, disk_io; capacity: volumes); every
// other group, and every group of a disabled item, is disabled.
func runtimeRunItems(cfg monitoringConfig, st hmExecutorStatus) []monitoringReportItem {
	out := []monitoringReportItem{}
	for _, it := range cfg.Items {
		p := it.Params
		running := []bool{st.Fast != nil && p.CPU, st.Fast != nil && p.Memory, st.Fast != nil && p.DiskIO, st.Capacity != nil && p.Volumes}
		ri := monitoringReportItem{ID: it.ID, Type: it.Type, State: "disabled", Groups: map[string]monitoringGroupState{}}
		for i, name := range mwParamGroups {
			g := monitoringGroupState{State: "disabled"}
			if it.Enabled && st.Running && running[i] {
				g.State, ri.State = "active", "active"
			}
			ri.Groups[name] = g
		}
		out = append(out, ri)
	}
	return out
}

// ---------------------------------------------------------------------------
// Protocol 2 wire form of an instruction

// ipcRuntimeInstructionV2 is the protocol 2 instruction: the protocol 1
// members plus the declaration's nonce and generation and the document of a
// run (base64url of its canonical bytes). reason is null for a run;
// config_seq, config_sha256 and document are null where a stop has none.
type ipcRuntimeInstructionV2 struct {
	Revision       string  `json:"revision"`
	Digest         string  `json:"digest"`
	Nonce          string  `json:"nonce"`
	Generation     string  `json:"generation"`
	DeviceID       string  `json:"device_id"`
	RegistrationID string  `json:"registration_id"`
	Action         string  `json:"action"`
	Reason         *string `json:"reason"`
	ConfigSeq      *int64  `json:"config_seq"`
	ConfigSHA256   *string `json:"config_sha256"`
	Document       *string `json:"document"`
}

var ipcRuntimeInstructionV2Members = []string{"revision", "digest", "nonce", "generation", "device_id", "registration_id", "action", "reason", "config_seq", "config_sha256", "document"}

// UnmarshalJSON decodes exactly the members (see exactObject).
func (in *ipcRuntimeInstructionV2) UnmarshalJSON(raw []byte) error {
	type plain ipcRuntimeInstructionV2
	var p plain
	if err := closedJSON(raw, &p); err != nil {
		return err
	}
	if err := exactObject(raw, ipcRuntimeInstructionV2Members, "reason", "config_seq", "config_sha256", "document"); err != nil {
		return fmt.Errorf("monitoring instruction: %w", err)
	}
	*in = ipcRuntimeInstructionV2(p)
	return nil
}

// runtimeInstructionV2 is the protocol 2 wire form of in for the
// declaration bound to nonce and generation.
func runtimeInstructionV2(in ipcRuntimeInstruction, nonce, generation string) *ipcRuntimeInstructionV2 {
	out := &ipcRuntimeInstructionV2{Revision: in.Revision, Digest: in.Digest, Nonce: nonce, Generation: generation,
		DeviceID: in.DeviceID, RegistrationID: in.RegistrationID, Action: in.Action, ConfigSeq: in.ConfigSeq, ConfigSHA256: in.ConfigSHA256}
	if in.document != nil {
		doc := b64.EncodeToString(in.document)
		out.Document = &doc
	} else {
		reason := in.Reason
		out.Reason = &reason
	}
	return out
}

// checkRuntimeInstructionV2 checks a protocol 2 instruction received by the
// runtime: bound to its device and registration and to the identity h it
// declared with, a digest of exactly its content and a stop of a known
// reason, or a run whose document is the canonical, digest-matching and
// supported (under the runtime's own capabilities caps) configuration of
// that version with exactly one enabled linux_host_metrics item. It returns
// the executor instruction and, for a run, the authorization to grant.
func checkRuntimeInstructionV2(w ipcRuntimeInstructionV2, st clientState, h ipcResponse, caps monitoringCapabilities) (monitoringInstruction, metricsAuthorization, error) {
	fail := func(what string) (monitoringInstruction, metricsAuthorization, error) {
		return monitoringInstruction{}, metricsAuthorization{}, errors.New("monitoring instruction: " + what)
	}
	if w.Nonce == "" || w.Nonce != h.Nonce || w.Generation != h.Generation {
		return fail("binding")
	}
	in := ipcRuntimeInstruction{Revision: w.Revision, Digest: w.Digest, DeviceID: w.DeviceID, RegistrationID: w.RegistrationID, Action: w.Action, ConfigSeq: w.ConfigSeq, ConfigSHA256: w.ConfigSHA256}
	if w.Reason != nil {
		in.Reason = *w.Reason
	}
	if w.Document != nil {
		doc, ok := mwBase64URL(*w.Document)
		if !ok || doc == nil {
			return fail("document")
		}
		in.document = doc
	}
	if !uuidV4.MatchString(in.Revision) || !mwHex64.MatchString(in.Digest) || in.Digest != in.contentDigest() {
		return fail("revision")
	}
	if in.DeviceID != st.DeviceID || in.RegistrationID != st.RegistrationID {
		return fail("binding")
	}
	if in.Action == monitoringActionStop {
		if w.Reason == nil {
			return fail("action")
		}
		if err := checkRuntimeStop(in, st.DeviceID, st.RegistrationID, monitoringRuntimeStopReasonsV2); err != nil {
			return monitoringInstruction{}, metricsAuthorization{}, err
		}
		return monitoringInstruction{Action: monitoringActionStop, Reason: in.Reason}, metricsAuthorization{}, nil
	}
	if in.Action != monitoringActionRun || w.Reason != nil || in.document == nil || in.pair() == nil {
		return fail("action")
	}
	p := *in.pair()
	if p.Seq < 1 || p.Seq > maxInt53 || p.SHA256 != mwDigest(in.document) {
		return fail("version")
	}
	if canonical, err := canonicalJSON(in.document); err != nil || !bytes.Equal(canonical, in.document) || checkMonitoringDocumentBinding(in.document, p.Seq, st.DeviceID) != nil {
		return fail("document")
	}
	cfg, err := runInstructionConfig(in, caps)
	if err != nil {
		return fail("document")
	}
	mi := monitoringInstruction{Action: monitoringActionRun, Config: cfg, Seq: p.Seq, SHA256: p.SHA256}
	plan, ok, err := hostMetricsPlanFromInstruction(mi)
	if err != nil || !ok {
		return fail("plan")
	}
	return mi, metricsAuthorization{Revision: in.Revision, ItemID: plan.ItemID, ConfigSeq: p.Seq}, nil
}

// ---------------------------------------------------------------------------
// Supervisor side

// negotiateMonitoring answers monitoring_protocols for the verified runtime
// peer (checked by the caller): the protocols this supervisor speaks, only
// for the broker's current health nonce, generation and release build.
func (b *managedBroker) negotiateMonitoring(r ipcRequest) ipcResponse {
	if len(r.Batch) != 0 {
		return ipcResponse{Error: "unexpected arguments"}
	}
	v := b.runtimeView()
	if v.err != nil {
		return ipcResponse{Error: v.err.Error()}
	}
	if r.Nonce == "" || r.Nonce != v.nonce || r.Generation != v.generation || r.Version != v.version || r.Source != v.source {
		return ipcResponse{Error: "stale monitoring declaration"}
	}
	return ipcResponse{MonitoringProtocols: []int{1, 2}}
}

// declareV2 is the monitoring_runtime_v2 IPC operation after the runtime
// peer check: the checks of declare with the declared capabilities, and the
// instruction for exactly these capabilities in the protocol 2 form.
func (f *monitoringRuntimeFacts) declareV2(r ipcRequest, uid, pid int) (*ipcRuntimeInstructionV2, error) {
	v := f.broker.runtimeView()
	if v.err != nil {
		return nil, v.err
	}
	if r.Nonce == "" || r.Nonce != v.nonce || r.Generation != v.generation || r.Version != v.version || r.Source != v.source {
		return nil, errors.New("stale monitoring declaration")
	}
	if v.binding != f.binding || r.RegistrationID != f.binding.RegistrationID {
		return nil, fmt.Errorf("%w: binding", errMonitoringRuntimeRefused)
	}
	caps, err := parseRuntimeCapabilities(r.Capabilities)
	if err != nil {
		return nil, fmt.Errorf("%w: capabilities", errMonitoringRuntimeRefused)
	}
	applied, items, err := parseRuntimeAppliedV2(r.Applied)
	if err != nil {
		return nil, fmt.Errorf("%w: applied", errMonitoringRuntimeRefused)
	}
	// The block (in v) and the hold are read at this publication: a
	// declaration after a completed block or hold is answered with its stop,
	// without waiting for the report cycle's next tick.
	held := f.isHeld()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.publishLocked(caps, 2, held, v.blocked)
	in := f.instructionLocked()
	if applied != nil && in != nil && applied.Revision == in.Revision && applied.Digest == in.Digest {
		ok := len(items) == 0
		if in.Action == monitoringActionRun {
			ok = checkRuntimeItems(items, *in, caps) == nil
		}
		if !ok {
			f.evidence = nil
			return nil, fmt.Errorf("%w: item states", errMonitoringRuntimeRefused)
		}
	}
	f.evidence = &monitoringRuntimeEvidence{UID: uid, PID: pid, Nonce: v.nonce, Generation: v.generation, Release: v.release, Binding: v.binding,
		Applied: applied, At: f.elapsed(), Protocol: 2, Caps: caps, Items: items}
	if in == nil {
		return nil, nil
	}
	return runtimeInstructionV2(*in, v.nonce, v.generation), nil
}

// runtimeDeclareV2 is the IPC entry of protocol 2: only an active binding
// accepts runtime declarations.
func (m *monitoringSupervisor) runtimeDeclareV2(r ipcRequest, uid, pid int) (*ipcRuntimeInstructionV2, error) {
	if m.active() == nil || m.runtime == nil {
		return nil, errors.New("monitoring not active")
	}
	return m.runtime.declareV2(r, uid, pid)
}

// ---------------------------------------------------------------------------
// Runtime side

// runtimeHostMetricsPhase is the first-tick offset of the runtime's
// collector schedules (nil: uniformly random in [0, interval)). A variable
// only so that tests can start sampling at once.
var runtimeHostMetricsPhase func(time.Duration) time.Duration

// runtimeAppliedV2 is what the runtime acknowledges in protocol 2.
type runtimeAppliedV2 struct {
	revision, digest string
	items            []monitoringReportItem
}

func (a *runtimeAppliedV2) wire() json.RawMessage {
	if a == nil {
		return json.RawMessage("null")
	}
	items := monitoringStatement{Items: a.items}.itemsWire()
	return json.RawMessage(mwCanonical(map[string]any{"revision": a.revision, "digest": a.digest, "items": items}))
}

func (a *runtimeAppliedV2) same(b *runtimeAppliedV2) bool {
	if a == nil || b == nil {
		return a == b
	}
	return bytes.Equal(a.wire(), b.wire())
}

// active reports whether a states an active item (running evidence).
func (a *runtimeAppliedV2) active() bool {
	if a == nil {
		return false
	}
	for _, it := range a.items {
		if it.State == "active" {
			return true
		}
	}
	return false
}

// runtimeMonitoring is the runtime's monitoring declaration state across
// both protocols. exec may be nil (never samples).
type runtimeMonitoring struct {
	v1   runtimeMonitoringState // protocol 1 (stop-only)
	gate *metricsGate
	exec *hostMetricsExecutor
	caps monitoringCapabilities // declared in protocol 2

	nonce    string // broker nonce the protocol was negotiated for
	protocol int    // 0: unknown, 1, 2
	applied  *runtimeAppliedV2
	failing  bool

	// grantNonce and grantGeneration are the broker identity of the
	// declaration whose run instruction granted the current authorization
	// (empty: none granted since the last withdrawal or stop).
	grantNonce, grantGeneration string
}

func newRuntimeMonitoring(gate *metricsGate, exec *hostMetricsExecutor) *runtimeMonitoring {
	return &runtimeMonitoring{v1: runtimeMonitoringState{gate: gate}, gate: gate, exec: exec, caps: monitoringRuntimeCapabilities()}
}

// halt stops collection: the executor retires its generation and revokes
// the gate (without an executor, the gate is revoked).
func (r *runtimeMonitoring) halt(reason string) {
	r.grantNonce, r.grantGeneration = "", ""
	if r.exec != nil {
		_ = r.exec.apply(monitoringInstruction{Action: monitoringActionStop, Reason: reason}, metricsAuthorization{})
		return
	}
	r.gate.revoke(reason)
}

// withdraw ends the authorization (sampling stops at once) and drops an
// acknowledgement that states active items, which would otherwise outlive
// the authority it reported. The executor keeps its generation, schedules
// and collector baselines, so a renewal of identical content resumes them;
// an acknowledgement that states nothing active (a stop, a run with no
// active group) stays, since it is still true.
func (r *runtimeMonitoring) withdraw(reason string) {
	r.gate.revoke(reason)
	r.grantNonce, r.grantGeneration = "", ""
	if r.applied.active() {
		r.applied = nil
	}
}

// effective reports whether the acknowledgement may be sent as it is for
// the broker identity h: one that states active items only while the gate
// still holds the authorization of exactly its revision (not revoked, not
// lapsed), granted for the declaration of identity h, and the executor
// still runs. Anything else is obsolete running evidence.
func (r *runtimeMonitoring) effective(h ipcResponse) bool {
	if !r.applied.active() {
		return true
	}
	auth, ok := r.gate.current()
	return ok && auth.Revision == r.applied.revision && r.grantNonce == h.Nonce && r.grantGeneration == h.Generation &&
		r.exec != nil && r.exec.status().Running
}

func (r *runtimeMonitoring) logOnce(log io.Writer, ctx context.Context, what string, err error) {
	if !r.failing && log != nil && ctx.Err() == nil {
		fmt.Fprintln(log, what, err)
	}
	r.failing = true
}

// step makes one declaration with the current broker identity and returns
// the delay before the next one (see the file comment).
func (r *runtimeMonitoring) step(ctx context.Context, call func(context.Context, ipcRequest) (ipcResponse, error), identity func() ipcResponse, st clientState, log io.Writer) time.Duration {
	h := identity()
	if r.grantNonce != "" && (r.grantNonce != h.Nonce || r.grantGeneration != h.Generation) {
		// The identity the authorization was granted for is gone: stop
		// sampling before anything else, so that a negotiation failing next
		// cannot keep it until it lapses.
		r.withdraw("broker identity changed")
	}
	if r.protocol == 0 || r.nonce != h.Nonce {
		p, err := r.negotiate(ctx, call, h)
		if err != nil {
			r.logOnce(log, ctx, "monitoring negotiation deferred:", err)
			return runtimeMonitoringRetry
		}
		if p == 1 && r.protocol != 1 {
			r.halt("stop-only supervisor")
		}
		r.nonce, r.protocol, r.applied = h.Nonce, p, nil
	}
	if r.protocol == 1 {
		return r.v1.step(ctx, call, h, st, log)
	}
	return r.stepV2(ctx, call, identity, h, st, log)
}

// negotiate asks the supervisor for its protocols: 2 when offered, 1 when it
// does not know the operation (an older supervisor) or offers only 1.
func (r *runtimeMonitoring) negotiate(ctx context.Context, call func(context.Context, ipcRequest) (ipcResponse, error), h ipcResponse) (int, error) {
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := call(callCtx, ipcRequest{Operation: monitoringProtocolsOp, Nonce: h.Nonce, Generation: h.Generation, Version: RuntimeBuildVersion, Source: RuntimeBuildCommit})
	switch {
	case err != nil && resp.Error == "unknown operation":
		return 1, nil
	case err != nil:
		return 0, err
	case slices.Contains(resp.MonitoringProtocols, 2):
		return 2, nil
	case slices.Contains(resp.MonitoringProtocols, 1):
		return 1, nil
	}
	return 0, errors.New("no common monitoring protocol")
}

// stepV2 is one protocol 2 declaration.
func (r *runtimeMonitoring) stepV2(ctx context.Context, call func(context.Context, ipcRequest) (ipcResponse, error), identity func() ipcResponse, h ipcResponse, st clientState, log io.Writer) time.Duration {
	if !r.effective(h) {
		// Expired, revoked or granted for another identity: declare no
		// running evidence until a fresh instruction is applied (the
		// declaration after that apply acknowledges it).
		r.withdraw("authorization not current")
	}
	req := ipcRequest{Operation: monitoringRuntimeV2Op, Nonce: h.Nonce, Generation: h.Generation, Version: RuntimeBuildVersion, Source: RuntimeBuildCommit,
		RegistrationID: st.RegistrationID, Capabilities: json.RawMessage(mwCanonical(r.caps.wire())), Applied: r.applied.wire()}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	resp, err := call(callCtx, req)
	cancel()
	moved := func() bool { now := identity(); return now.Nonce != h.Nonce || now.Generation != h.Generation }
	if err != nil {
		if resp.Error != "" {
			// An explicit refusal: no authorization and no running
			// evidence until a valid answer is applied; the executor keeps
			// its generation (and baselines).
			r.withdraw("monitoring declaration refused")
		}
		r.logOnce(log, ctx, "monitoring declaration deferred:", err)
		if moved() {
			r.withdraw("broker identity changed")
			return runtimeMonitoringAckDelay // declare again with the new identity
		}
		return runtimeMonitoringRetry
	}
	r.failing = false
	if moved() {
		// A reply bound to an identity that is no longer current is never
		// applied.
		r.withdraw("monitoring reply of a previous broker identity")
		return runtimeMonitoringAckDelay
	}
	var next *runtimeAppliedV2
	if w := resp.RuntimeInstruction; w == nil {
		r.halt("no instruction offered")
	} else if in, auth, err := checkRuntimeInstructionV2(*w, st, h, r.caps); err != nil {
		r.halt("invalid instruction")
		if log != nil {
			fmt.Fprintln(log, "monitoring instruction refused:", err)
		}
	} else if in.Action == monitoringActionStop {
		r.halt(in.Reason)
		next = &runtimeAppliedV2{revision: w.Revision, digest: w.Digest, items: []monitoringReportItem{}}
	} else if r.exec == nil {
		r.withdraw("no collector executor")
	} else if err := r.exec.authorize(in, auth); err != nil {
		r.grantNonce, r.grantGeneration = "", ""
		if log != nil {
			fmt.Fprintln(log, "monitoring run instruction not applied:", err)
		}
	} else {
		r.grantNonce, r.grantGeneration = h.Nonce, h.Generation
		next = &runtimeAppliedV2{revision: w.Revision, digest: w.Digest, items: runtimeRunItems(in.Config, r.exec.status())}
	}
	if !next.same(r.applied) {
		r.applied = next
		if next != nil {
			return runtimeMonitoringAckDelay
		}
	}
	return runtimeMonitoringInterval
}

// runRuntimeMonitoringRun is the runtime's declaration loop (step at its own
// cadence). It never touches readiness, heartbeats or the spools and closes
// the executor (revoking the gate) when ctx ends.
func runRuntimeMonitoringRun(ctx context.Context, call func(context.Context, ipcRequest) (ipcResponse, error), identity func() ipcResponse, st clientState, gate *metricsGate, exec *hostMetricsExecutor, log io.Writer) {
	r := newRuntimeMonitoring(gate, exec)
	defer func() {
		if exec != nil {
			exec.close()
		} else {
			gate.revoke("shutdown")
		}
	}()
	for ctx.Err() == nil {
		if sleepContext(ctx, r.step(ctx, call, identity, st, log)) != nil {
			return
		}
	}
}
