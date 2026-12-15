//go:build linux

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Authenticated runtime facts for the supervisor monitoring tick
// (F12-S4H2D3, contract F12-S4H2 Slice 4, stop-only part).
//
// Since F12-S4I3 this stop-only exchange is protocol 1 and stays unchanged
// for older peers; a negotiated protocol 2 (monitoring_run_linux.go) adds
// the runtime's actual capabilities, run instructions and item states. The
// supervisor-side facts below serve both: the instruction is derived under
// the capabilities of the declaring runtime (protocol 1: stop-only), and a
// statement is composed from an acknowledgement of exactly the current
// revision. The description that follows is the protocol 1 behavior.
//
// The managed runtime declares over the broker socket, with the root-only
// supervisor as the only reader, what it can run and which monitoring
// instruction it has applied (IPC operation monitoring_runtime). This
// runtime runs no collector: it declares exactly configuration format 1 and
// no item type (stop-only) and acknowledges only stop instructions, which it
// satisfies by running nothing. Nothing here integrates metric collectors or
// the metrics spool, declares an item type, schema, group or role, or
// fabricates a sample or a successful apply.
//
// Supervisor side. The instruction is derived from the stored config state
// under the stop-only capabilities and the broker's D5 block and published
// by the report cycle (Instruct) under its cycle mutex; a revision (fresh
// UUID v4) is issued whenever the instruction content changes, even for the
// same configuration pair, and its digest names the content. decision_pending
// (Q-C1) and any non-stop action publish no instruction (nothing is
// consumed). A declaration is accepted only from the verified runtime peer
// (handleIPC: UID, kernel PID equal to the unit's MainPID, executable of the
// current release) with the broker's current health nonce, lifecycle
// generation and release build, for the enrolled registration, and with
// exactly the stop-only capabilities. It is kept in memory only and is
// rechecked at every use (same process as MainPID, same executable, current
// readiness, nonce, generation, release and binding, at most
// monitoringRuntimeEvidenceTTL old); anything else drops it. A supervisor
// restart, a runtime restart, a release, binding or configuration change and
// expiry therefore all invalidate it.
//
// The tick asks for capabilities (configuration fetch is permitted only with
// valid evidence) and for a statement about the report basis. A statement
// is composed only when the evidence acknowledges exactly the revision of
// the instruction derived from the same stored state:
//
//	withheld basis          + acknowledged stop withheld of that pair
//	                          → result withheld, nothing running, no items
//	applied_candidate basis + acknowledged stop disabled of that pair
//	                          → result applied, running that pair, no items
//	rejected basis          + acknowledged stop disabled of the last good
//	                          pair (running it) or another stop (nothing
//	                          running) → result rejected with the code
//
// Under stop-only capabilities applied_candidate occurs only for documents
// without items (the bootstrap document, a deleted item); a document with a
// disabled linux_host_metrics item is unsupported_item_type and, with no
// enabled item, decision_pending (Q-C1): no instruction and no statement.

const (
	monitoringRuntimeOp = "monitoring_runtime"

	// monitoringRuntimeEvidenceTTL is the longest a declaration counts as
	// current evidence. The runtime declares every runtimeMonitoringInterval.
	monitoringRuntimeEvidenceTTL = 30 * time.Second

	monitoringRuntimeRejectedMessage = "configuration not supported by this runtime"
)

// Runtime-side cadence (variables only so tests can shorten them):
// declarations every interval, after a refusal or transport failure (for
// example an older supervisor that does not know the operation) after retry,
// and an acknowledgement of a new revision after ackDelay.
var (
	runtimeMonitoringInterval = 10 * time.Second
	runtimeMonitoringRetry    = 60 * time.Second
	runtimeMonitoringAckDelay = time.Second
)

// monitoringStopOnlyCapabilities is the only declaration of this runtime:
// configuration format 1 and no item type.
func monitoringStopOnlyCapabilities() monitoringCapabilities {
	return monitoringCapabilities{ConfigFormats: []int64{monitoringFormat}, ItemTypes: map[string]monitoringTypeCapabilities{}}
}

// monitoringRuntimeStopReasons are the stop reasons an instruction may carry.
var monitoringRuntimeStopReasons = []string{
	monitoringStopBlocked, monitoringRefusalInactive, monitoringRefusalNotProvided, monitoringStopNoConfig,
	monitoringStopWithheld, monitoringStopNoRuntime, monitoringStopUnsupported, monitoringStopDisabled,
}

// ipcRuntimeInstruction is the instruction offered to the runtime. ConfigSeq
// and ConfigSHA256 name the version it is about: the last good version for
// stop disabled (the runtime runs its zero enabled items), the withheld
// version for stop withheld, else null.
type ipcRuntimeInstruction struct {
	Revision       string  `json:"revision"`
	Digest         string  `json:"digest"`
	DeviceID       string  `json:"device_id"`
	RegistrationID string  `json:"registration_id"`
	Action         string  `json:"action"`
	Reason         string  `json:"reason"`
	ConfigSeq      *int64  `json:"config_seq"`
	ConfigSHA256   *string `json:"config_sha256"`

	// document holds the exact canonical bytes of the running version of a
	// run instruction (F12-S4I3, protocol 2 only); nil for every stop. It is
	// never part of the protocol 1 wire form.
	document []byte
}

// ipcRuntimeInstructionMembers are the members of an instruction: each
// required and spelled exactly; only the version may be null.
var ipcRuntimeInstructionMembers = []string{"revision", "digest", "device_id", "registration_id", "action", "reason", "config_seq", "config_sha256"}

// UnmarshalJSON decodes an instruction of exactly its members (see
// exactObject); encoding/json alone would accept case variants of a member
// name, the last of which wins.
func (in *ipcRuntimeInstruction) UnmarshalJSON(raw []byte) error {
	type plain ipcRuntimeInstruction
	var p plain
	if err := closedJSON(raw, &p); err != nil {
		return err
	}
	if err := exactObject(raw, ipcRuntimeInstructionMembers, "config_seq", "config_sha256"); err != nil {
		return fmt.Errorf("monitoring instruction: %w", err)
	}
	*in = ipcRuntimeInstruction(p)
	return nil
}

// ipcRuntimeApplied names the instruction the runtime has applied.
type ipcRuntimeApplied struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
}

// ipcRuntimeAppliedMembers are the members of a non-null applied: both
// required, non-null and spelled exactly.
var ipcRuntimeAppliedMembers = []string{"revision", "digest"}

// exactObject checks that raw is an object with exactly the members names,
// each present once, spelled exactly (no case variant, which encoding/json
// would also map to the field) and non-null unless nullable; no other member.
func exactObject(raw []byte, names []string, nullable ...string) error {
	if err := checkDuplicateKeys(raw); err != nil {
		return err
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || len(members) != len(names) {
		return errors.New("object members")
	}
	return requiredObject(raw, names, nullable...)
}

// ipcRuntimeRequest is the closed wire shape of monitoring_runtime.
type ipcRuntimeRequest struct {
	Operation      string          `json:"operation"`
	Nonce          string          `json:"nonce"`
	Generation     string          `json:"generation"`
	Version        string          `json:"version"`
	Source         string          `json:"source_commit"`
	RegistrationID string          `json:"registration_id"`
	Capabilities   json.RawMessage `json:"capabilities"`
	Applied        json.RawMessage `json:"applied"`
}

// ipcRuntimeMembers are the members of monitoring_runtime: each required and
// spelled exactly; only applied may be null.
var ipcRuntimeMembers = []string{"operation", "nonce", "generation", "version", "source_commit", "registration_id", "capabilities", "applied"}

// pair returns the version an instruction is about, or nil.
func (in ipcRuntimeInstruction) pair() *monitoringVersion {
	if in.ConfigSeq == nil || in.ConfigSHA256 == nil {
		return nil
	}
	return &monitoringVersion{Seq: *in.ConfigSeq, SHA256: *in.ConfigSHA256}
}

// contentDigest is the SHA-256 of the canonical instruction content (every
// member except revision and digest). A stop has the same digest in both
// protocols; a run (protocol 2) also covers its document (base64url) and
// has a null reason.
func (in ipcRuntimeInstruction) contentDigest() string {
	var seq, sha any
	if p := in.pair(); p != nil {
		seq, sha = mwNumber(p.Seq), p.SHA256
	}
	content := map[string]any{
		"action": in.Action, "config_seq": seq, "config_sha256": sha, "device_id": in.DeviceID,
		"reason": in.Reason, "registration_id": in.RegistrationID,
	}
	if in.document != nil {
		content["document"], content["reason"] = b64.EncodeToString(in.document), nil
	}
	return mwDigest(mwCanonical(content))
}

// checkRuntimeInstruction checks an instruction received by the runtime
// against its own binding: shape, digest of its content, a stop action with
// a known reason and a version exactly where the reason requires one.
func checkRuntimeInstruction(in ipcRuntimeInstruction, deviceID, registrationID string) error {
	return checkRuntimeStop(in, deviceID, registrationID, monitoringRuntimeStopReasons)
}

// checkRuntimeStop is checkRuntimeInstruction with the stop reasons of the
// protocol (protocol 2 adds held).
func checkRuntimeStop(in ipcRuntimeInstruction, deviceID, registrationID string, reasons []string) error {
	fail := func(what string) error { return errors.New("monitoring instruction: " + what) }
	if in.document != nil {
		return fail("document")
	}
	if !uuidV4.MatchString(in.Revision) || !mwHex64.MatchString(in.Digest) || in.Digest != in.contentDigest() {
		return fail("revision")
	}
	if in.DeviceID != deviceID || in.RegistrationID != registrationID {
		return fail("binding")
	}
	if in.Action != monitoringActionStop || !hmContains(reasons, in.Reason) {
		return fail("action")
	}
	if (in.ConfigSeq == nil) != (in.ConfigSHA256 == nil) {
		return fail("version")
	}
	if p := in.pair(); p != nil && (p.Seq < 0 || p.Seq > maxInt53 || !mwHex64.MatchString(p.SHA256)) {
		return fail("version")
	}
	withVersion := in.Reason == monitoringStopDisabled || in.Reason == monitoringStopWithheld
	if withVersion != (in.pair() != nil) {
		return fail("version")
	}
	return nil
}

// monitoringRuntimeInstructionFor derives the instruction content (without
// revision) for the stored state st under the stop-only capabilities and the
// block. It returns false when no instruction is offered: decision_pending,
// a run action (impossible under stop-only capabilities) or an invalid state.
func monitoringRuntimeInstructionFor(b reportOutboxBinding, st monitoringConfigState, blocked bool) (ipcRuntimeInstruction, bool) {
	return monitoringRuntimeContentFor(b, st, monitoringStopOnlyCapabilities(), blocked, false)
}

// monitoringRuntimeContentFor derives the instruction content (without
// revision) for the stored state st under the capabilities of the declaring
// runtime, the block and a durable hold (F12-S4I3). Only a trusted, valid
// and supported last-good document with an enabled item under exactly these
// capabilities yields a run (with that document's bytes); a hold yields stop
// held. It returns false when no instruction is offered: decision_pending or
// an invalid state.
func monitoringRuntimeContentFor(b reportOutboxBinding, st monitoringConfigState, caps monitoringCapabilities, blocked, held bool) (ipcRuntimeInstruction, bool) {
	instr, _, err := deriveMonitoringInstruction(st, &caps, blocked)
	if err != nil || instr.Action != monitoringActionStop && instr.Action != monitoringActionRun {
		return ipcRuntimeInstruction{}, false
	}
	out := ipcRuntimeInstruction{DeviceID: b.DeviceID, RegistrationID: b.RegistrationID, Action: instr.Action, Reason: instr.Reason}
	if held && !blocked {
		out.Action, out.Reason = monitoringActionStop, monitoringStopHeld
	}
	if out.Action == monitoringActionRun {
		g := st.LastGood
		if g == nil || g.Seq != instr.Seq || g.SHA256 != instr.SHA256 {
			return ipcRuntimeInstruction{}, false
		}
		seq, sha := g.Seq, g.SHA256
		out.ConfigSeq, out.ConfigSHA256, out.document = &seq, &sha, mwCloneBytes(g.Document)
		out.Digest = out.contentDigest()
		return out, true
	}
	var v *monitoringVersion
	switch instr.Reason {
	case monitoringStopDisabled:
		if g := st.LastGood; g != nil {
			v = &monitoringVersion{Seq: g.Seq, SHA256: g.SHA256}
		}
	case monitoringStopWithheld:
		if h := st.High; h != nil {
			v = &monitoringVersion{Seq: h.Seq, SHA256: h.SHA256}
		}
	}
	if v != nil {
		seq, sha := v.Seq, v.SHA256
		out.ConfigSeq, out.ConfigSHA256 = &seq, &sha
	}
	out.Digest = out.contentDigest()
	// The runtime must accept what is offered (any revision will do here).
	probe := out
	probe.Revision = "00000000-0000-4000-8000-000000000000"
	if checkRuntimeStop(probe, b.DeviceID, b.RegistrationID, monitoringRuntimeStopReasonsV2) != nil {
		return ipcRuntimeInstruction{}, false
	}
	return out, true
}

// ---------------------------------------------------------------------------
// Supervisor side

// monitoringRuntimeEvidence is one accepted declaration. It is never changed
// after it is stored; a newer declaration replaces it.
type monitoringRuntimeEvidence struct {
	UID, PID   int
	Nonce      string
	Generation string
	Release    string // manifest digest of the release the peer runs
	Binding    reportOutboxBinding
	Applied    *ipcRuntimeApplied
	At         time.Duration // monotonic time of the declaration

	// F12-S4I3: the protocol of the declaration (1: stop-only frame, 2: run
	// instructions), the capabilities it declared (protocol 1: exactly the
	// stop-only capabilities) and, for protocol 2, the item states it stated
	// with its acknowledgement (nil: none).
	Protocol int
	Caps     monitoringCapabilities
	Items    []monitoringReportItem
}

// monitoringRuntimeFacts are the runtime facts of one active binding. It
// implements monitoringFacts for the report cycle.
type monitoringRuntimeFacts struct {
	broker  *managedBroker
	binding reportOutboxBinding
	elapsed func() time.Duration

	// held reports a durable hold of the report cycle (its handle stopped
	// for good: guard held, retained or uncertain). Set before use; nil: none.
	// Called without f.mu.
	held func() bool

	mu       sync.Mutex // leaf; never held across file, socket or service I/O or with another lock
	instr    *ipcRuntimeInstruction
	evidence *monitoringRuntimeEvidence
	// The inputs of the last Instruct (st nil: none yet). The instruction is
	// derived from them and the capabilities of the declaring runtime.
	st      *monitoringConfigState
	blocked bool
	// The capabilities and protocol of the last publication (protocol 0:
	// none yet, stop-only). Instruct keeps them, so a declaration that lapsed
	// meanwhile does not change the instruction's content.
	pubCaps     monitoringCapabilities
	pubProtocol int
}

func newMonitoringRuntimeFacts(b *managedBroker, bnd reportOutboxBinding, elapsed func() time.Duration) *monitoringRuntimeFacts {
	if elapsed == nil {
		start := time.Now()
		elapsed = func() time.Duration { return time.Since(start) }
	}
	return &monitoringRuntimeFacts{broker: b, binding: bnd, elapsed: elapsed}
}

func (f *monitoringRuntimeFacts) isHeld() bool { return f.held != nil && f.held() }

// isBlocked reports the broker's persistent D5 block now. Management and
// telemetry set it at any time (never cleared in the process), so every
// publication reads it instead of relying on the value of the last tick.
// Called without f.mu (lock order: the broker's mu is never taken under it).
func (b *managedBroker) isBlocked() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.blocked
}

// Instruct publishes the instruction for the stored state st and the block
// under the capabilities of the last declaration that was offered one
// (stop-only before any). The revision changes exactly when the content
// changes.
func (f *monitoringRuntimeFacts) Instruct(st monitoringConfigState, blocked bool) {
	held, live := f.isHeld(), f.broker.isBlocked()
	f.mu.Lock()
	defer f.mu.Unlock()
	c := st.clone()
	f.st, f.blocked = &c, blocked
	caps, protocol := monitoringStopOnlyCapabilities(), 1
	if f.pubProtocol != 0 {
		caps, protocol = f.pubCaps, f.pubProtocol
	}
	f.publishLocked(caps, protocol, held, live)
}

// publishLocked derives the instruction of the stored inputs for a runtime
// of caps and protocol and publishes it; the revision changes exactly when
// the content changes. held and blocked are the durable hold and the
// broker's D5 block read by the caller just before f.mu, so an issuance or
// renewal never outlives a block or hold completed before the publication
// (the stored block of the last tick also counts). Only protocol 2 sees a
// hold (protocol 1 is the unchanged stop-only exchange). Pure computation
// under f.mu.
func (f *monitoringRuntimeFacts) publishLocked(caps monitoringCapabilities, protocol int, held, blocked bool) {
	f.pubCaps, f.pubProtocol = caps.clone(), protocol
	if f.st == nil {
		f.instr = nil
		return
	}
	next, ok := monitoringRuntimeContentFor(f.binding, *f.st, caps, f.blocked || blocked, held && protocol >= 2)
	if ok && f.instr != nil && f.instr.Digest == next.Digest {
		return
	}
	var err error
	if ok {
		next.Revision, err = newUUIDv4()
	}
	if !ok || err != nil {
		// No instruction: nothing new can be acknowledged.
		f.instr = nil
		return
	}
	f.instr = &next
}

// instruction returns a copy of the published instruction, or nil.
func (f *monitoringRuntimeFacts) instruction() *ipcRuntimeInstruction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.instructionLocked()
}

func (f *monitoringRuntimeFacts) instructionLocked() *ipcRuntimeInstruction {
	if f.instr == nil {
		return nil
	}
	in := *f.instr
	in.document = mwCloneBytes(in.document)
	return &in
}

// drop forgets ev if it is still the stored evidence.
func (f *monitoringRuntimeFacts) drop(ev *monitoringRuntimeEvidence) {
	f.mu.Lock()
	if f.evidence == ev {
		f.evidence = nil
	}
	f.mu.Unlock()
}

// brokerRuntimeView is what evidence is checked against.
type brokerRuntimeView struct {
	nonce, generation, release, version, source string
	binding                                     reportOutboxBinding
	blocked                                     bool // the D5 block (read with the rest under the broker's mu)
	err                                         error
}

func (b *managedBroker) runtimeView() brokerRuntimeView {
	b.mu.Lock()
	ref := b.j.Current
	if b.j.Phase == "verifying" {
		ref = b.j.Target
	}
	v := brokerRuntimeView{generation: b.j.Generation, release: ref.Digest, binding: reportOutboxBinding{DeviceID: b.state.DeviceID, RegistrationID: b.state.RegistrationID},
		blocked: b.blocked}
	b.mu.Unlock()
	m, _, err := verifyRuntimeManifest(ref.Manifest, ref.Signature, b.trust)
	if err != nil {
		v.err = errors.New("release refused")
	} else {
		v.version, v.source = m.Version, m.SourceCommit
	}
	b.healthMu.Lock()
	v.nonce = b.nonce
	b.healthMu.Unlock()
	return v
}

// fresh reports whether ev is at most monitoringRuntimeEvidenceTTL old now.
func (f *monitoringRuntimeFacts) fresh(ev *monitoringRuntimeEvidence) bool {
	now := f.elapsed()
	return now >= ev.At && now-ev.At <= monitoringRuntimeEvidenceTTL
}

// current returns the stored evidence if it is still valid now, else nil.
// It queries the service manager and /proc (I/O, runtimePeer: MainPID and
// executable) without a lock; callers hold no monitoring lock except the
// cycle mutex. Only the checks after that I/O decide: the broker's current
// nonce, generation, release and binding, the readiness and, last, under
// the leaf lock, that ev is still the stored evidence (a newer declaration,
// for example one that no longer acknowledges the instruction, supersedes
// it) and its age. Evidence that failed a check is dropped; superseded
// evidence is only not returned.
func (f *monitoringRuntimeFacts) current(ctx context.Context) *monitoringRuntimeEvidence {
	f.mu.Lock()
	ev := f.evidence
	f.mu.Unlock()
	if ev == nil {
		return nil
	}
	b := f.broker
	if !f.fresh(ev) || ev.Binding != f.binding || !b.runtimePeer(ctx, ev.UID, ev.PID) {
		f.drop(ev)
		return nil
	}
	v := b.runtimeView()
	if v.err != nil || v.nonce == "" || v.nonce != ev.Nonce || v.generation != ev.Generation || v.release != ev.Release ||
		v.binding != ev.Binding || !b.healthMatches(ev.PID, ev.Generation) {
		f.drop(ev)
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.evidence != ev {
		return nil
	}
	if !f.fresh(ev) {
		f.evidence = nil
		return nil
	}
	return ev
}

// Capabilities returns the capabilities of the current runtime's
// declaration while it is valid (protocol 1: stop-only), else nil (no
// configuration fetch).
func (f *monitoringRuntimeFacts) Capabilities(ctx context.Context) *monitoringCapabilities {
	ev := f.current(ctx)
	if ev == nil {
		return nil
	}
	c := ev.Caps.clone()
	return &c
}

// Statement composes what the runtime's acknowledgement supports about the
// basis of st (see the file comment), or false.
func (f *monitoringRuntimeFacts) Statement(ctx context.Context, st monitoringConfigState, caps monitoringCapabilities, basis monitoringReportBasis) (monitoringStatement, bool) {
	ev := f.current(ctx)
	if ev == nil || ev.Applied == nil {
		return monitoringStatement{}, false
	}
	if !bytes.Equal(mwCanonical(caps.wire()), mwCanonical(ev.Caps.wire())) {
		return monitoringStatement{}, false
	}
	// The instruction of exactly this state under the declared capabilities
	// must be the published one and acknowledged by its revision; a fetch
	// that changed it waits for a new acknowledgement.
	want, ok := monitoringRuntimeContentFor(f.binding, st, ev.Caps, false, ev.Protocol >= 2 && f.isHeld())
	in := f.instruction()
	if !ok || in == nil || in.Digest != want.Digest || ev.Applied.Revision != in.Revision || ev.Applied.Digest != in.Digest {
		return monitoringStatement{}, false
	}
	// Item states: only those stated with this acknowledgement, and only
	// for a run of a document that has the items (never for a stop).
	run := in.Action == monitoringActionRun
	if run {
		if checkRuntimeItems(ev.Items, *in, ev.Caps) != nil {
			return monitoringStatement{}, false
		}
	} else if len(ev.Items) != 0 {
		return monitoringStatement{}, false
	}
	about := monitoringVersion{Seq: basis.ConfigSeq, SHA256: basis.ConfigSHA256}
	running := in.pair()
	s := monitoringStatement{Config: about, Capabilities: ev.Caps.clone()}
	switch basis.Kind {
	case monitoringBasisWithheld:
		if in.Reason != monitoringStopWithheld || running == nil || *running != about {
			return monitoringStatement{}, false
		}
		s.Result = "withheld"
	case monitoringBasisAppliedCandidate:
		if !(run || in.Reason == monitoringStopDisabled) || running == nil || *running != about {
			return monitoringStatement{}, false
		}
		s.Result, s.Running = "applied", running
	case monitoringBasisRejected:
		switch {
		case (run || in.Reason == monitoringStopDisabled) && running != nil && running.Seq < about.Seq:
			s.Running = running
		case !run && (in.Reason == monitoringStopUnsupported || in.Reason == monitoringStopNoConfig):
		default:
			return monitoringStatement{}, false
		}
		s.Result, s.Error = "rejected", &monitoringReportError{Code: basis.Code, Message: monitoringRuntimeRejectedMessage}
	default:
		return monitoringStatement{}, false
	}
	if run {
		s.Items = cloneReportItems(ev.Items)
	}
	return s, true
}

var errMonitoringRuntimeRefused = errors.New("monitoring declaration refused")

// declare is the monitoring_runtime IPC operation after the runtime peer
// check (uid, pid of the verified peer): it validates the declaration
// against the broker's current health nonce, generation, release build and
// enrolled registration, stores it as evidence and returns the published
// instruction (nil: none).
func (f *monitoringRuntimeFacts) declare(r ipcRequest, uid, pid int) (*ipcRuntimeInstruction, error) {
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
	caps, ok := mwDecode(r.Capabilities, 3)
	stopOnly := monitoringStopOnlyCapabilities()
	if !ok || mwCapabilities(caps) != nil || !bytes.Equal(mwCanonical(caps), mwCanonical(stopOnly.wire())) {
		return nil, fmt.Errorf("%w: capabilities", errMonitoringRuntimeRefused)
	}
	var applied *ipcRuntimeApplied
	if !bytes.Equal(bytes.TrimSpace(r.Applied), []byte("null")) {
		var a ipcRuntimeApplied
		if closedJSON(r.Applied, &a) != nil || exactObject(r.Applied, ipcRuntimeAppliedMembers) != nil || !uuidV4.MatchString(a.Revision) || !mwHex64.MatchString(a.Digest) {
			return nil, fmt.Errorf("%w: applied", errMonitoringRuntimeRefused)
		}
		applied = &a
	}
	ev := &monitoringRuntimeEvidence{UID: uid, PID: pid, Nonce: v.nonce, Generation: v.generation, Release: v.release, Binding: v.binding, Applied: applied, At: f.elapsed(),
		Protocol: 1, Caps: stopOnly}
	held := f.isHeld()
	f.mu.Lock()
	f.evidence = ev
	// A stop-only peer is offered the stop-only instruction (unchanged
	// protocol 1 exchange; a peer that declared more before is replaced).
	f.publishLocked(stopOnly, 1, held, v.blocked)
	in := f.instructionLocked()
	f.mu.Unlock()
	if in != nil && checkRuntimeInstruction(*in, f.binding.DeviceID, f.binding.RegistrationID) != nil {
		in = nil // never more than a protocol 1 stop
	}
	return in, nil
}

// runtimeDeclare is the IPC entry: only an active binding accepts runtime
// declarations.
func (m *monitoringSupervisor) runtimeDeclare(r ipcRequest, uid, pid int) (*ipcRuntimeInstruction, error) {
	if m.active() == nil || m.runtime == nil {
		return nil, errors.New("monitoring not active")
	}
	return m.runtime.declare(r, uid, pid)
}

// ---------------------------------------------------------------------------
// Runtime side

// runtimeMonitoringState is the runtime's own monitoring state: the last
// instruction it applied (nil: none), whether the last call failed and the
// metrics gate (D7) its answers revoke (nil: none).
type runtimeMonitoringState struct {
	applied *ipcRuntimeApplied
	failing bool
	gate    *metricsGate
}

// step makes one declaration with the broker identity h and returns the
// delay before the next one. It declares the stop-only capabilities with
// the hello nonce and generation and the last applied instruction, and
// applies a valid stop instruction by acknowledging it in the next
// declaration (this runtime runs nothing, so a stop is in effect). A
// refusal or failed call (for example an older supervisor that closes the
// connection without an answer) changes nothing and is retried later; only
// the first failure of a series is logged.
//
// Metrics gate (D7): every answered declaration revokes the authorization to
// sample unless it carries a trusted running instruction. Protocol 1
// accepts stop instructions only, so a stop (including the D5 block), an
// absent instruction (D4 decision_pending) or an invalid one revokes; a
// failed call changes nothing and an authorization then lapses after
// metricsAuthorizationTTL. Report acknowledgements and report holds never
// reach the runtime and never grant.
func (s *runtimeMonitoringState) step(ctx context.Context, call func(context.Context, ipcRequest) (ipcResponse, error), h ipcResponse, st clientState, log io.Writer) time.Duration {
	applied := json.RawMessage("null")
	if s.applied != nil {
		applied, _ = json.Marshal(s.applied)
	}
	req := ipcRequest{Operation: monitoringRuntimeOp, Nonce: h.Nonce, Generation: h.Generation, Version: RuntimeBuildVersion, Source: RuntimeBuildCommit,
		RegistrationID: st.RegistrationID, Capabilities: json.RawMessage(mwCanonical(monitoringStopOnlyCapabilities().wire())), Applied: applied}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	r, err := call(callCtx, req)
	cancel()
	if err != nil {
		if !s.failing && log != nil && ctx.Err() == nil {
			fmt.Fprintln(log, "monitoring declaration deferred:", err)
		}
		s.failing = true
		return runtimeMonitoringRetry
	}
	s.failing = false
	switch in := r.Instruction; {
	case in == nil:
		s.gate.revoke("no instruction offered")
	case checkRuntimeInstruction(*in, st.DeviceID, st.RegistrationID) != nil:
		s.gate.revoke("invalid instruction")
	default:
		s.gate.revoke("stop " + in.Reason)
		if s.applied == nil || s.applied.Revision != in.Revision || s.applied.Digest != in.Digest {
			s.applied = &ipcRuntimeApplied{Revision: in.Revision, Digest: in.Digest}
			return runtimeMonitoringAckDelay
		}
	}
	return runtimeMonitoringInterval
}
