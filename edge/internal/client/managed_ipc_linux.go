//go:build linux

package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"
)

const maxIPCRequest = 360 << 10
const maxIPCResponse = 2 << 20

type ipcRequest struct {
	Operation  string          `json:"operation"`
	Nonce      string          `json:"nonce,omitempty"`
	Generation string          `json:"generation,omitempty"`
	Version    string          `json:"version,omitempty"`
	Source     string          `json:"source_commit,omitempty"`
	Batch      json.RawMessage `json:"batch,omitempty"`
	// monitoring_continue only (F12-S4H2D2): the exact exhausted head and
	// the operator's reason.
	ReportID   string `json:"report_id,omitempty"`
	ReportSeq  int64  `json:"report_seq,omitempty"`
	BodySHA256 string `json:"body_sha256,omitempty"`
	Reason     string `json:"reason,omitempty"`
	// monitoring_runtime and monitoring_runtime_v2 only (F12-S4H2D3,
	// F12-S4I3): the runtime's binding, capabilities and last applied
	// instruction (null: none).
	RegistrationID string          `json:"registration_id,omitempty"`
	Capabilities   json.RawMessage `json:"capabilities,omitempty"`
	Applied        json.RawMessage `json:"applied,omitempty"`
}

// continuationArgs reports whether any monitoring_continue member is set.
func (r ipcRequest) continuationArgs() bool {
	return r.ReportID != "" || r.ReportSeq != 0 || r.BodySHA256 != "" || r.Reason != ""
}

// runtimeArgs reports whether any member only the runtime declarations have
// is set.
func (r ipcRequest) runtimeArgs() bool {
	return r.RegistrationID != "" || len(r.Capabilities) != 0 || len(r.Applied) != 0
}

// ipcLegacyRequest is the closed wire shape of every operation that predates
// monitoring_continue, exactly as it was decoded before that operation
// existed (encoding/json member names, case-insensitive).
type ipcLegacyRequest struct {
	Operation  string          `json:"operation"`
	Nonce      string          `json:"nonce,omitempty"`
	Generation string          `json:"generation,omitempty"`
	Version    string          `json:"version,omitempty"`
	Source     string          `json:"source_commit,omitempty"`
	Batch      json.RawMessage `json:"batch,omitempty"`
}

// ipcContinueRequest is the closed wire shape of monitoring_continue.
type ipcContinueRequest struct {
	Operation  string `json:"operation"`
	ReportID   string `json:"report_id"`
	ReportSeq  int64  `json:"report_seq"`
	BodySHA256 string `json:"body_sha256"`
	Reason     string `json:"reason"`
}

// ipcContinueMembers are the members of monitoring_continue: each required,
// non-null and spelled exactly (no case alias), and no other member.
var ipcContinueMembers = []string{"operation", "report_id", "report_seq", "body_sha256", "reason"}

var errIPCRequestShape = errors.New("IPC request shape")

// decodeIPCRequest decodes one request frame by member presence, per
// operation. A request whose operation is neither monitoring_continue nor
// monitoring_runtime decodes as before those operations existed, so their
// members (even empty, zero or null, under any case) stay unknown.
// monitoring_continue and monitoring_runtime accept exactly their own
// members, so any other member (even empty or null) is refused.
func decodeIPCRequest(raw []byte) (ipcRequest, error) {
	var l ipcLegacyRequest
	if closedJSON(raw, &l) == nil && l.Operation != "monitoring_continue" && !isMonitoringRuntimeOp(l.Operation) {
		return ipcRequest{Operation: l.Operation, Nonce: l.Nonce, Generation: l.Generation, Version: l.Version, Source: l.Source, Batch: l.Batch}, nil
	}
	if r, ok := decodeIPCRuntimeRequest(raw); ok {
		return r, nil
	}
	var c ipcContinueRequest
	var members map[string]json.RawMessage
	if closedJSON(raw, &c) != nil || json.Unmarshal(raw, &members) != nil || len(members) != len(ipcContinueMembers) || requiredObject(raw, ipcContinueMembers) != nil || c.Operation != "monitoring_continue" {
		return ipcRequest{}, errIPCRequestShape
	}
	return ipcRequest{Operation: c.Operation, ReportID: c.ReportID, ReportSeq: c.ReportSeq, BodySHA256: c.BodySHA256, Reason: c.Reason}, nil
}

// decodeIPCRuntimeRequest decodes monitoring_runtime and (F12-S4I3, same
// members) monitoring_runtime_v2: exactly its members, each present and
// spelled exactly, only applied may be null.
func decodeIPCRuntimeRequest(raw []byte) (ipcRequest, bool) {
	var r ipcRuntimeRequest
	var members map[string]json.RawMessage
	if closedJSON(raw, &r) != nil || json.Unmarshal(raw, &members) != nil || len(members) != len(ipcRuntimeMembers) || requiredObject(raw, ipcRuntimeMembers, "applied") != nil || !isMonitoringRuntimeOp(r.Operation) {
		return ipcRequest{}, false
	}
	return ipcRequest{Operation: r.Operation, Nonce: r.Nonce, Generation: r.Generation, Version: r.Version, Source: r.Source,
		RegistrationID: r.RegistrationID, Capabilities: members["capabilities"], Applied: members["applied"]}, true
}

// readIPCRequest reads and decodes the one request frame of an accepted
// connection after checking its kernel peer credentials (root or the runtime
// UID). The caller sets the connection deadline.
func (b *managedBroker) readIPCRequest(c *net.UnixConn) (ipcRequest, *syscall.Ucred, error) {
	cred, e := peerCredentials(c)
	if e != nil {
		return ipcRequest{}, nil, e
	}
	if int(cred.Uid) != b.cfg.UID && cred.Uid != 0 {
		return ipcRequest{}, nil, errors.New("IPC peer refused")
	}
	raw, e := readIPCLine(c, maxIPCRequest)
	if e != nil {
		return ipcRequest{}, nil, e
	}
	r, e := decodeIPCRequest(raw)
	if e != nil {
		return ipcRequest{}, nil, e
	}
	return r, cred, nil
}

type ipcResponse struct {
	Error      string            `json:"error,omitempty"`
	Addresses  []reportedAddress `json:"addresses,omitempty"`
	State      *clientState      `json:"state,omitempty"`
	Nonce      string            `json:"nonce,omitempty"`
	Generation string            `json:"generation,omitempty"`
	Version    string            `json:"version,omitempty"`
	Source     string            `json:"source_commit,omitempty"`
	Status     int               `json:"status,omitempty"`
	Body       []byte            `json:"body,omitempty"`
	Snapshot   any               `json:"snapshot,omitempty"`
	// monitoring_runtime only (F12-S4H2D3); absent: no instruction.
	Instruction *ipcRuntimeInstruction `json:"instruction,omitempty"`
	// F12-S4I3, only in answers to monitoring_protocols and
	// monitoring_runtime_v2 (never to a protocol 1 runtime): the protocols
	// the supervisor speaks, and the protocol 2 instruction (absent: none).
	MonitoringProtocols []int                    `json:"monitoring_protocols,omitempty"`
	RuntimeInstruction  *ipcRuntimeInstructionV2 `json:"runtime_instruction,omitempty"`
}

func ipcCall(ctx context.Context, socket string, r ipcRequest) (ipcResponse, error) {
	var out ipcResponse
	d := net.Dialer{Timeout: 5 * time.Second}
	c, e := d.DialContext(ctx, "unix", socket)
	if e != nil {
		return out, e
	}
	defer c.Close()
	deadline := time.Now().Add(45 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	b, e := marshal(r)
	if e != nil || len(b) > maxIPCRequest {
		return out, errors.New("IPC request bound")
	}
	if _, e = c.Write(append(b, '\n')); e != nil {
		return out, e
	}
	responseLimit := maxIPCResponse
	if r.Operation == "interfaces" {
		responseLimit = 8 << 10
	}
	raw, e := readIPCLine(c, responseLimit)
	if e != nil {
		return out, e
	}
	if e = closedJSON(raw, &out); e != nil {
		return out, e
	}
	if out.Error != "" {
		return out, errors.New(out.Error)
	}
	return out, nil
}
func readIPCLine(r io.Reader, limit int) ([]byte, error) {
	br := bufio.NewReader(io.LimitReader(r, int64(limit+1)))
	var data []byte
	for {
		part, e := br.ReadSlice('\n')
		data = append(data, part...)
		if len(data) > limit {
			return nil, errors.New("IPC frame too large")
		}
		if e == nil {
			return bytes.TrimSuffix(data, []byte{'\n'}), nil
		}
		if e != bufio.ErrBufferFull {
			return nil, errors.New("IPC incomplete frame")
		}
	}
}
func peerCredentials(c *net.UnixConn) (*syscall.Ucred, error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return nil, e
	}
	var cred *syscall.Ucred
	var se error
	e = raw.Control(func(fd uintptr) { cred, se = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if e != nil {
		return nil, e
	}
	return cred, se
}
func (b *managedBroker) runtimePeer(ctx context.Context, uid, pid int) bool {
	if uid != b.cfg.UID || pid <= 0 || b.service == nil || b.releases == nil || b.releases.f == nil {
		return false
	}
	main, e := b.service.PID(ctx)
	if e != nil || main != pid {
		return false
	}
	b.mu.Lock()
	ref := b.j.Current
	if b.j.Phase == "verifying" {
		ref = b.j.Target
	}
	b.mu.Unlock()
	exe, e := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return e == nil && exe == b.releases.f.Name()+"/"+releaseName(ref)
}
func (b *managedBroker) handleIPC(ctx context.Context, r ipcRequest, uid, pid int) ipcResponse {
	// Continuation members belong to monitoring_continue only. The wire
	// decode already refuses them by presence; this covers in-process callers.
	if r.Operation != "monitoring_continue" && r.continuationArgs() || !isMonitoringRuntimeOp(r.Operation) && r.runtimeArgs() {
		return ipcResponse{Error: "unexpected arguments"}
	}
	if r.Operation == "status" {
		if uid != 0 && uid != b.cfg.UID {
			return ipcResponse{Error: "peer refused"}
		}
		ready := b.localReady(ctx)
		// Monitoring status leaves only: never the cycle mutex, a store or I/O.
		mon := b.monitoring.view()
		b.mu.Lock()
		defer b.mu.Unlock()
		if ready {
			b.healthMu.Lock()
			ready = ctx.Err() == nil && b.startupComplete && b.readyGeneration == b.j.Generation
			b.healthMu.Unlock()
		}
		switch b.j.Phase {
		case "repair_required", "switching", "rollback", "verifying":
			ready = false
		}
		return ipcResponse{Snapshot: map[string]any{"local_ready": ready, "generation": b.j.Generation, "network_state": "unverified", "instance": b.cfg.Instance, "phase": b.j.Phase, "current_digest": b.j.Current.Digest, "target_digest": b.j.Target.Digest, "policy_seq": b.high.Policy, "report_seq": b.high.Report, "report_pending": len(b.high.Outbox), "reports_dropped": b.high.Dropped, "error": b.j.Error, "management_error": b.lastError, "intervention_required": b.blocked, "suppressed": b.j.Suppressed, "monitoring": mon.member(b.blocked, b.high.Blocked)}}
	}
	if r.Operation == "monitoring_continue" {
		// Root only (contract §6); the runtime peer never gains it.
		if uid != 0 {
			return ipcResponse{Error: "peer refused"}
		}
		if r.Nonce != "" || r.Generation != "" || r.Version != "" || r.Source != "" || len(r.Batch) != 0 {
			return ipcResponse{Error: "monitoring continuation refused: unexpected arguments"}
		}
		out, e := b.monitoring.continueRetry(r.ReportID, r.ReportSeq, r.BodySHA256, r.Reason, uid)
		if e != nil {
			return ipcResponse{Error: e.Error()}
		}
		return ipcResponse{Snapshot: out}
	}
	if !b.runtimePeer(ctx, uid, pid) {
		return ipcResponse{Error: "runtime peer refused"}
	}
	switch r.Operation {
	case "interfaces":
		if r.Nonce != "" || r.Generation != "" || r.Version != "" || r.Source != "" || len(r.Batch) != 0 {
			return ipcResponse{Error: "interface operation takes no arguments"}
		}
		return ipcResponse{Addresses: collectAddresses(supervisorInterfaces())}
	case "hello":
		b.mu.Lock()
		ref := b.j.Current
		if b.j.Phase == "verifying" {
			ref = b.j.Target
		}
		generation := b.j.Generation
		st := clientState{Version: 1, Audience: b.state.Audience, Status: statusEnrolled, RegistrationID: b.state.RegistrationID, DeviceID: b.state.DeviceID, CustomerID: b.state.CustomerID, KeyThumbprint: b.state.KeyThumbprint}
		b.mu.Unlock()
		m, _, e := verifyRuntimeManifest(ref.Manifest, ref.Signature, b.trust)
		if e != nil {
			return ipcResponse{Error: "release refused"}
		}
		b.healthMu.Lock()
		nonce := b.nonce
		b.healthMu.Unlock()
		return ipcResponse{State: &st, Nonce: nonce, Generation: generation, Version: m.Version, Source: m.SourceCommit}
	case "ready":
		b.mu.Lock()
		generation := b.j.Generation
		ref := b.j.Current
		if b.j.Phase == "verifying" {
			ref = b.j.Target
		}
		b.mu.Unlock()
		m, _, e := verifyRuntimeManifest(ref.Manifest, ref.Signature, b.trust)
		if e != nil {
			return ipcResponse{Error: "release refused"}
		}
		b.healthMu.Lock()
		defer b.healthMu.Unlock()
		if r.Nonce == "" || r.Nonce != b.nonce || r.Generation != generation || r.Version != m.Version || r.Source != m.SourceCommit {
			return ipcResponse{Error: "stale readiness"}
		}
		now := time.Now()
		if b.readyPID != pid || b.readyGeneration != generation || b.readyNonce != b.nonce || b.readyLast.IsZero() || now.Sub(b.readyLast) > 3*time.Second {
			b.readyPID = pid
			b.readyAt = now
			b.readyGeneration = generation
			b.readyNonce = b.nonce
		}
		b.readyLast = now
		return ipcResponse{}
	case "batch":
		return b.telemetry(ctx, r.Batch)
	case monitoringRuntimeOp:
		// Verified runtime peer only (above); never the root operator.
		if r.continuationArgs() || len(r.Batch) != 0 {
			return ipcResponse{Error: "unexpected arguments"}
		}
		in, e := b.monitoring.runtimeDeclare(r, uid, pid)
		if e != nil {
			return ipcResponse{Error: e.Error()}
		}
		return ipcResponse{Instruction: in}
	case monitoringProtocolsOp:
		// F12-S4I3 negotiation; legacy request shape, verified runtime peer.
		return b.negotiateMonitoring(r)
	case monitoringRuntimeV2Op:
		if r.continuationArgs() || len(r.Batch) != 0 {
			return ipcResponse{Error: "unexpected arguments"}
		}
		in, e := b.monitoring.runtimeDeclareV2(r, uid, pid)
		if e != nil {
			return ipcResponse{Error: e.Error()}
		}
		return ipcResponse{RuntimeInstruction: in}
	default:
		return ipcResponse{Error: "unknown operation"}
	}
}

// validateManagedBatch is the broker's batch admission. A batch is either
// heartbeat-only (validateManagedHeartbeatBatch, unchanged) or, since
// F12-S4I4, host_metrics-only: the envelope has exactly the Center's member
// names (exactBatchEnvelope) and every record passes the metrics queue's own
// record check (checkMetricsRecord: canonical bytes within the stored record
// bound, the closed envelope, a UUID v4 id, a record time and a host_metrics
// schema 1 body accepted by validateHostMetricsBody). The first record's
// type selects the class; a batch mixing the two, or with any other type, is
// refused as a whole. Admission is structural: whether a record may be
// sampled is decided in the runtime when it is committed to its queue (D7),
// and whether its configuration version and the registration's agent role
// hold is decided by the Center (intake role gate, Core binding), so queued
// backlog is delivered whatever the current monitoring state is.
func validateManagedBatch(body []byte) (string, []string, error) {
	batchID, records, e := decodeManagedBatch(body)
	if e != nil {
		return "", nil, e
	}
	var first struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(records[0], &first) != nil || first.Type != "host_metrics" {
		return validateManagedHeartbeatBatch(body)
	}
	if e := exactBatchEnvelope(body); e != nil {
		return "", nil, e
	}
	var ids []string
	seen := map[string]bool{}
	for _, raw := range records {
		facts, e := checkMetricsRecord(raw)
		if e != nil {
			return "", nil, errors.New("host_metrics record: " + e.Error())
		}
		if seen[facts.id] {
			return "", nil, errors.New("host_metrics record: duplicate id")
		}
		seen[facts.id] = true
		ids = append(ids, facts.id)
	}
	return batchID, ids, nil
}

// decodeManagedBatch checks the batch envelope and bounds (telemetry API
// version 1: at most 256 KiB and 100 records, a UUID v4 batch id).
func decodeManagedBatch(body []byte) (string, []json.RawMessage, error) {
	var batch struct {
		Format  int               `json:"format"`
		BatchID string            `json:"batch_id"`
		Records []json.RawMessage `json:"records"`
	}
	if len(body) > 256<<10 || closedJSON(body, &batch) != nil || batch.Format != 1 || !uuidV4.MatchString(batch.BatchID) || len(batch.Records) == 0 || len(batch.Records) > 100 {
		return "", nil, errors.New("batch schema/bounds")
	}
	return batch.BatchID, batch.Records, nil
}

// managedBatchMembers are the batch envelope members of telemetry API
// version 1, exactly as the Center's intake (BatchEnvelope) requires them.
var managedBatchMembers = []string{"format", "batch_id", "records"}

// exactBatchEnvelope checks that the envelope has exactly the members
// managedBatchMembers, with these exact names. decodeManagedBatch alone does
// not: Go's struct decoding matches member names case-insensitively, so
// {"Format":1,"BATCH_ID":…,"Records":[…]} would decode, and a case variant
// next to the exact name would be merged into one field.
func exactBatchEnvelope(body []byte) error {
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil || len(members) != len(managedBatchMembers) {
		return errors.New("batch envelope members")
	}
	for _, name := range managedBatchMembers {
		if _, ok := members[name]; !ok {
			return errors.New("batch envelope members")
		}
	}
	return nil
}

// validateManagedHeartbeatBatch is the heartbeat-only admission, unchanged
// since before F12-S4I4: heartbeat schema 1 records with an empty
// roles_active.
func validateManagedHeartbeatBatch(body []byte) (string, []string, error) {
	batchID, records, e := decodeManagedBatch(body)
	if e != nil {
		return "", nil, e
	}
	var ids []string
	seen := map[string]bool{}
	for _, raw := range records {
		if requiredObject(raw, []string{"id", "type", "schema", "occurred_at", "body"}) != nil {
			return "", nil, errors.New("record required members")
		}
		var envelope map[string]json.RawMessage
		_ = json.Unmarshal(raw, &envelope)
		if requiredObject(envelope["body"], []string{"seq", "agent_version", "roles_active", "uptime_seconds", "clock", "host", "addresses", "spool"}) != nil {
			return "", nil, errors.New("body required members")
		}
		var bodyFields map[string]json.RawMessage
		_ = json.Unmarshal(envelope["body"], &bodyFields)
		if requiredObject(bodyFields["clock"], []string{"offset_ms", "uncertainty_ms"}, "uncertainty_ms") != nil || requiredObject(bodyFields["spool"], []string{"pending_records", "pending_bytes", "dropped_overflow_total", "dropped_rejected_total", "dropped_expired_total", "oldest_occurred_at"}, "oldest_occurred_at") != nil {
			return "", nil, errors.New("clock/spool members")
		}
		var r heartbeatRecord
		if closedJSON(raw, &r) != nil || r.Type != "heartbeat" || r.Schema != 1 || r.Body.Corrupt != nil || len(r.Body.RolesActive) != 0 || checkHeartbeat(&r) != nil || seen[r.ID] {
			return "", nil, errors.New("heartbeat schema")
		}
		if textField(r.Body.Host.Hostname, 253) != r.Body.Host.Hostname || textField(r.Body.Host.OS, 32) != r.Body.Host.OS || textField(r.Body.Host.OSVersion, 128) != r.Body.Host.OSVersion || textField(r.Body.Host.Arch, 32) != r.Body.Host.Arch {
			return "", nil, errors.New("host schema")
		}
		for _, a := range r.Body.Addresses {
			ip := net.ParseIP(a.Address)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || a.Prefix < 0 || a.Prefix > 128 || ip.To4() != nil && a.Prefix > 32 || textField(a.Interface, 64) != a.Interface {
				return "", nil, errors.New("address schema")
			}
		}
		if r.Body.Spool.OldestOccurred != nil {
			if _, e := parseRecordTime(*r.Body.Spool.OldestOccurred); e != nil {
				return "", nil, errors.New("spool oldest timestamp")
			}
		}
		canonical, e := canonicalJSON(raw)
		if e != nil || !bytes.Equal(canonical, raw) {
			return "", nil, errors.New("record canonical bytes")
		}
		seen[r.ID] = true
		ids = append(ids, r.ID)
	}
	return batchID, ids, nil
}

func (b *managedBroker) telemetry(ctx context.Context, body []byte) ipcResponse {
	batchID, ids, e := validateManagedBatch(body)
	if e != nil {
		return ipcResponse{Error: ipcBatchRefused}
	}
	b.mu.Lock()
	blocked, offset := b.blocked, b.state.ClockOffsetSeconds
	b.mu.Unlock()
	if blocked {
		return ipcResponse{Error: "management intervention required"}
	}
	for attempt := 0; attempt < 2; attempt++ {
		jti, e := newUUIDv4()
		if e != nil {
			return ipcResponse{Error: "random unavailable"}
		}
		proof, e := telemetryProof(b.key, b.state.KeyThumbprint, b.cfg.Telemetry, body, time.Now().Unix()+offset, jti, currentFingerprint(&b.state))
		if e != nil {
			return ipcResponse{Error: "proof unavailable"}
		}
		req, e := http.NewRequestWithContext(ctx, "POST", b.cfg.Telemetry+"/batches", bytes.NewReader(body))
		if e != nil {
			return ipcResponse{Error: "telemetry configuration"}
		}
		req.Header.Set("Authorization", "TAM-Edge "+proof)
		req.Header.Set("Content-Type", "application/json")
		res, e := b.http.Do(req)
		if e != nil {
			return ipcResponse{Error: "telemetry transport failed"}
		}
		data, e := readBody(res.Body)
		res.Body.Close()
		if e != nil {
			return ipcResponse{Error: "telemetry response bound"}
		}
		a := classify(res.StatusCode, res.Header, data, nil, batchID, ids)
		if a.class == classClockSkew && attempt == 0 {
			n := a.serverMs/1000 - time.Now().Unix()
			if n >= -86400 && n <= 86400 {
				offset = n
				continue
			}
		}
		if res.StatusCode == 200 && a.class != classFinal {
			return ipcResponse{Error: "invalid telemetry ACK"}
		}
		if a.class == classRevoked {
			b.mu.Lock()
			b.blocked = true
			b.lastError = "registration_revoked"
			b.high.Blocked = b.lastError
			persistErr := b.control.save("highwater.json", &b.high)
			if persistErr != nil {
				b.mu.Unlock()
				return ipcResponse{Error: "intervention persistence failed"}
			}
			b.mu.Unlock()
		}
		return ipcResponse{Status: res.StatusCode, Body: data}
	}
	return ipcResponse{Error: "telemetry clock retry exhausted"}
}
func (b *managedBroker) serveIPC(ctx context.Context, socket string) error {
	// The run directory has already been descriptor-validated and is root-owned.
	if fi, e := os.Lstat(socket); e == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return errors.New("unexpected socket path")
		}
		if e = os.Remove(socket); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if e != nil {
		return e
	}
	if e = os.Chown(socket, 0, b.cfg.GID); e != nil {
		l.Close()
		return e
	}
	if e = os.Chmod(socket, 0660); e != nil {
		l.Close()
		return e
	}
	b.serveIPCListener(ctx, l)
	return nil
}

// serveIPCListener runs the accept loop of the broker socket on l until ctx
// ends: bounded concurrent connections, per-connection deadlines, the rate
// limits and one telemetry request at a time.
func (b *managedBroker) serveIPCListener(ctx context.Context, l *net.UnixListener) {
	controlSlots := make(chan struct{}, 4)
	telemetrySlots := make(chan struct{}, 1)
	var rateMu sync.Mutex
	lastBatch := time.Time{}
	lastControl := time.Time{}
	controlCount := 0
	go func() { <-ctx.Done(); l.Close() }()
	go func() {
		defer l.Close()
		for {
			c, e := l.AcceptUnix()
			if e != nil {
				return
			}
			select {
			case controlSlots <- struct{}{}:
			default:
				c.Close()
				continue
			}
			go func(c *net.UnixConn) {
				defer c.Close()
				defer func() { <-controlSlots }()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				r, cred, e := b.readIPCRequest(c)
				if e != nil {
					return
				}
				_ = c.SetDeadline(time.Now().Add(50 * time.Second))
				rateMu.Lock()
				now := time.Now()
				limited := false
				if r.Operation == "batch" {
					limited = now.Sub(lastBatch) < time.Second
					lastBatch = now
				} else {
					if now.Sub(lastControl) >= time.Second {
						lastControl = now
						controlCount = 0
					}
					controlCount++
					limited = controlCount > 10
				}
				rateMu.Unlock()
				var out ipcResponse
				if limited {
					out.Error = "IPC rate limit"
				} else if r.Operation == "batch" {
					select {
					case telemetrySlots <- struct{}{}:
						out = b.handleIPC(ctx, r, int(cred.Uid), int(cred.Pid))
						<-telemetrySlots
					default:
						out.Error = "telemetry busy"
					}
				} else {
					out = b.handleIPC(ctx, r, int(cred.Uid), int(cred.Pid))
				}
				data, e := json.Marshal(out)
				if e == nil && len(data) <= maxIPCResponse {
					_, _ = c.Write(append(data, '\n'))
				}
			}(c)
		}
	}()
}
