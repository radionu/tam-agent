//go:build linux

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"
)

type managedConfig struct {
	Instance      string   `json:"instance"`
	BootstrapID   string   `json:"bootstrap_id,omitempty"`
	BootstrapPlan string   `json:"bootstrap_plan,omitempty"`
	UID           int      `json:"uid"`
	GID           int      `json:"gid"`
	Audience      string   `json:"audience"`
	Telemetry     string   `json:"telemetry"`
	Repository    string   `json:"repository"`
	PublisherKeys []string `json:"publisher_keys"`
}
type releaseRef struct {
	Digest    string `json:"digest"`
	Manifest  []byte `json:"manifest"`
	Signature string `json:"signature"`
}
type managedJournal struct {
	Format              int        `json:"format"`
	Phase               string     `json:"phase"`
	Current             releaseRef `json:"current"`
	Previous            releaseRef `json:"previous"`
	Target              releaseRef `json:"target"`
	Highest             string     `json:"highest"`
	HighestDigest       string     `json:"highest_digest"`
	PolicySeq           int64      `json:"policy_seq"`
	Attempt             string     `json:"attempt_id"`
	Suppressed          string     `json:"suppressed"`
	Boot                string     `json:"boot"`
	StartTick           int64      `json:"start_tick"`
	Generation          string     `json:"generation"`
	Error               string     `json:"error"`
	PreparationFailures int        `json:"preparation_failures"`
	RollbackStarted     bool       `json:"rollback_started"`
}
type reportEvent struct {
	ID       string          `json:"id"`
	Body     json.RawMessage `json:"body"`
	Terminal bool            `json:"terminal"`
}
type managedHighwater struct {
	Format       int           `json:"format"`
	Blocked      string        `json:"blocked,omitempty"`
	TargetDigest string        `json:"target_digest,omitempty"`
	Policy       int64         `json:"policy"`
	Report       int64         `json:"report"`
	Dropped      int64         `json:"dropped"`
	Outbox       []reportEvent `json:"outbox"`
}
type policyArtifact struct {
	runtimeArtifact
	URL *string `json:"url"`
}
type policyTarget struct {
	ReleaseID      string             `json:"release_id"`
	Product        string             `json:"product"`
	Version        string             `json:"version"`
	Digest         string             `json:"manifest_sha256"`
	Manifest       string             `json:"manifest"`
	Signature      string             `json:"signature"`
	KeyID          string             `json:"key_id"`
	UpdateProtocol int                `json:"update_protocol"`
	StateFormat    runtimeStateFormat `json:"state_format"`
	UpgradeFromMin *string            `json:"upgrade_from_min"`
	Artifact       policyArtifact     `json:"artifact"`
}
type managedPolicy struct {
	Device       string        `json:"device_id"`
	Registration string        `json:"registration_id"`
	JTI          string        `json:"request_jti"`
	Seq          int64         `json:"policy_seq"`
	Issued       string        `json:"issued_at"`
	Expires      string        `json:"expires_at"`
	Target       *policyTarget `json:"target"`
	Withheld     *string       `json:"target_withheld"`
}
type policyEnvelope struct {
	Policy     managedPolicy `json:"policy"`
	ServerTime string        `json:"server_time"`
}
type policyGrant struct {
	Policy   managedPolicy
	Manifest runtimeManifest
	Ref      releaseRef
	Artifact runtimeArtifact
	Deadline time.Time
}
type managedBroker struct {
	cfg                               managedConfig
	control, staging, releases, links *managedDir
	key                               ed25519.PrivateKey
	state                             clientState
	trust                             map[string]ed25519.PublicKey
	http                              *http.Client
	artifactHTTP                      *http.Client
	management                        sync.Mutex // Serializes the entire management exchange, including persistence.
	mu                                sync.Mutex
	j                                 managedJournal
	high                              managedHighwater
	service                           runtimeService
	nonce                             string
	readyPID                          int
	readyAt                           time.Time
	readyLast                         time.Time
	readyGeneration                   string
	readyNonce                        string
	startupComplete                   bool // In-memory barrier; never restored from disk.
	healthMu                          sync.Mutex
	healthClock                       func() time.Time // Test seam for healthMatches; nil means time.Now.
	blocked                           bool
	lastError                         string
	monitoring                        *monitoringSupervisor // set once before IPC starts (F12-S4H2D1)
}

func managedHTTP() *http.Client {
	return &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, DisableCompression: true, MaxConnsPerHost: 2}, CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect }}
}
func secureAudience(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.RawPath == "" && u.Fragment == "" && !strings.HasSuffix(s, "/")
}

// enrolledStateAdmitted is the enrolled-state admission rule applied after
// validateState by every path that acts for the enrolled identity: the broker
// startup load and explicit monitoring activation.
func enrolledStateAdmitted(s *clientState, audience string) bool {
	return s.Status == statusEnrolled && s.Audience == audience && s.Counter <= math.MaxInt64
}

func (b *managedBroker) load() error {
	raw, e := b.control.read("state.json", 16384)
	if e != nil {
		return fmt.Errorf("S2c enrolled state prerequisite: %w", e)
	}
	if e = closedJSON(raw, &b.state); e != nil {
		return e
	}
	if e = validateState(&b.state); e != nil {
		return e
	}
	if !enrolledStateAdmitted(&b.state, b.cfg.Audience) {
		return errors.New("enrolled identity/audience prerequisite")
	}
	raw, e = b.control.read("identity.key", 4096)
	if e != nil {
		return e
	}
	p, rest := pem.Decode(raw)
	if p == nil || p.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("identity key")
	}
	k, e := x509.ParsePKCS8PrivateKey(p.Bytes)
	if e != nil {
		return e
	}
	var ok bool
	b.key, ok = k.(ed25519.PrivateKey)
	if !ok || thumbprint(b.key.Public().(ed25519.PublicKey)) != b.state.KeyThumbprint {
		return errors.New("identity key binding")
	}
	raw, e = b.control.read("journal.json", 65536)
	if e != nil {
		return fmt.Errorf("S2c verified initial release journal prerequisite: %w", e)
	}
	if e = requiredObject(raw, []string{"format", "phase", "current", "highest", "highest_digest"}); e != nil {
		return e
	}
	if e = closedJSON(raw, &b.j); e != nil {
		return e
	}
	if _, e = parseRuntimeVersion(b.j.Highest); e != nil || !digestPattern.MatchString(b.j.HighestDigest) {
		return errors.New("journal highest committed prerequisite")
	}
	if b.j.Format != 1 {
		return errors.New("journal format")
	}
	raw, e = b.control.read("highwater.json", 4<<20)
	if e != nil {
		return fmt.Errorf("S2c highwater prerequisite: %w", e)
	}
	if e = requiredObject(raw, []string{"format", "policy", "report", "dropped", "outbox"}); e != nil {
		return e
	}
	if e = closedJSON(raw, &b.high); e != nil {
		return e
	}
	if b.high.Format != 1 || b.high.Policy < 0 || b.high.Report < 0 || b.high.Dropped < 0 || len(b.high.Outbox) > 500 {
		return errors.New("highwater format/bounds")
	}
	for _, r := range b.high.Outbox {
		if !uuidV4.MatchString(r.ID) || len(r.Body) > 8192 {
			return errors.New("report outbox corrupt")
		}
	}
	b.blocked = b.high.Blocked != ""
	b.lastError = b.high.Blocked
	if e = b.verifyRelease(b.j.Current); e != nil {
		return e
	}
	return nil
}

// exchange performs one signed management request and returns its
// structured result. The error is exactly the one signed() returns on each
// path (nil only for status 200); classify by Outcome, never by its text.
// The whole call, including the clock retry and the offset and block
// persistence, runs under b.management; b.mu only guards state/highwater.
// A caller must hold neither lock.
func (b *managedBroker) exchange(ctx context.Context, method, path string, body []byte) (managementResponse, error) {
	return b.exchangeCore(ctx, method, path, body, true)
}

// exchangeOnce is the single-attempt entry of the same signed exchange for
// monitoring reports (F12-S4H2B, G-N5). It shares every step of exchange
// (block check, counter persistence, signing, HTTP client, refusal parsing,
// D5 block persistence) except the automatic clock retry: a valid 401
// clock_skew answer still stores the learned offset, but the call then
// returns that first refusal (Attempts 1, ClockRetried false) instead of
// sending again. The next call signs with the stored offset. An offset save
// failure is managementStageOffsetSave, as in exchange. So each call hands
// at most one request to the HTTP client.
func (b *managedBroker) exchangeOnce(ctx context.Context, method, path string, body []byte) (managementResponse, error) {
	return b.exchangeCore(ctx, method, path, body, false)
}

func (b *managedBroker) exchangeCore(ctx context.Context, method, path string, body []byte, clockRetry bool) (managementResponse, error) {
	b.management.Lock()
	defer b.management.Unlock()
	attempts, retried := 0, false
	done := func(r managementResponse, e error) (managementResponse, error) {
		r.Attempts, r.ClockRetried = attempts, retried
		return r, e
	}
	local := func(stage managementStage, e error) (managementResponse, error) {
		return done(managementResponse{Outcome: managementLocal, Stage: stage}, e)
	}
	for retry := 0; retry < 2; retry++ {
		b.mu.Lock()
		if b.blocked {
			b.mu.Unlock()
			return local(managementStageBlocked, errors.New("management intervention required"))
		}
		if b.state.Counter >= math.MaxInt64 {
			b.mu.Unlock()
			return local(managementStageCounterExhausted, errors.New("management counter exhausted"))
		}
		b.state.Counter++
		e := b.control.save("state.json", &b.state)
		ctr, offset := b.state.Counter, b.state.ClockOffsetSeconds
		b.mu.Unlock()
		if e != nil {
			return local(managementStageCounterSave, e)
		}
		jti, e := newUUIDv4()
		if e != nil {
			return local(managementStageJTI, e)
		}
		proof, e := signJSON(b.key, requestHeader{Alg: "EdDSA", Typ: typRequest, Ver: 1, Kid: b.state.KeyThumbprint}, requestPayload{Aud: b.cfg.Audience, Htm: method, Htu: b.cfg.Audience + path, Bsh: bodyHash(body), Iat: time.Now().Unix() + offset, Jti: jti, Ctr: ctr, Mfp: currentFingerprint(&b.state)})
		if e != nil {
			return local(managementStageSign, e)
		}
		req, e := http.NewRequestWithContext(ctx, method, b.cfg.Audience+path, bytes.NewReader(body))
		if e != nil {
			return local(managementStageRequest, e)
		}
		req.Header.Set("Authorization", "TAM-Edge "+proof)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		attempts++
		res, e := b.http.Do(req)
		if e != nil {
			return done(managementResponse{Outcome: managementTransport, JTI: jti, Canceled: ctx.Err() != nil}, errors.New("management transport failed"))
		}
		data, e := io.ReadAll(io.LimitReader(res.Body, managementResponseMax+1))
		res.Body.Close()
		if e != nil || len(data) > managementResponseMax {
			return done(managementResponse{Outcome: managementBodyFault, Status: res.StatusCode, JTI: jti}, errors.New("management response bound"))
		}
		if res.StatusCode == 200 {
			return done(managementResponse{Outcome: managementAnswered, Status: 200, JTI: jti, Body: data}, nil)
		}
		refusal := parseManagementRefusal(data)
		answer := managementResponse{Outcome: managementRefused, Status: res.StatusCode, JTI: jti, Refusal: refusal}
		code := refusal.LegacyCode
		if res.StatusCode == 401 && code == "clock_skew" && retry == 0 {
			server, e := time.Parse(time.RFC3339Nano, refusal.LegacyServerTime)
			n := server.Unix() - time.Now().Unix()
			if e == nil && n >= -86400 && n <= 86400 {
				b.mu.Lock()
				b.state.ClockOffsetSeconds = n
				e = b.control.save("state.json", &b.state)
				b.mu.Unlock()
				if e != nil {
					answer.Outcome, answer.Stage = managementLocal, managementStageOffsetSave
					return done(answer, e)
				}
				if clockRetry {
					retried = true
					continue
				}
			}
		}
		if hmContains(managementBlockCodes, code) {
			b.mu.Lock()
			b.blocked = true
			b.lastError = code
			b.high.Blocked = code
			persistErr := b.control.save("highwater.json", &b.high)
			if persistErr != nil {
				b.mu.Unlock()
				answer.Outcome, answer.Stage = managementLocal, managementStageBlockSave
				return done(answer, persistErr)
			}
			b.mu.Unlock()
			answer.BlockedCode = code
		}
		return done(answer, fmt.Errorf("management HTTP %d (%s)", res.StatusCode, textField(code, 64)))
	}
	return local(managementStageRetryExhausted, errors.New("clock retry exhausted"))
}

// signed is the legacy view of exchange used by every existing caller.
func (b *managedBroker) signed(ctx context.Context, method, path string, body []byte) ([]byte, string, error) {
	r, e := b.exchange(ctx, method, path, body)
	if e != nil {
		return nil, r.JTI, e
	}
	return r.Body, r.JTI, nil
}
func (b *managedBroker) poll(ctx context.Context) (*policyGrant, error) {
	start := time.Now()
	data, jti, e := b.signed(ctx, "GET", "/update-policy", nil)
	if e != nil {
		return nil, e
	}
	if e = requiredObject(data, []string{"policy", "server_time"}); e != nil {
		return nil, e
	}
	var envelopeFields map[string]json.RawMessage
	_ = json.Unmarshal(data, &envelopeFields)
	if e = requiredObject(envelopeFields["policy"], []string{"device_id", "registration_id", "request_jti", "policy_seq", "issued_at", "expires_at", "target", "target_withheld"}, "target", "target_withheld"); e != nil {
		return nil, e
	}
	var env policyEnvelope
	if e = closedJSON(data, &env); e != nil {
		return nil, e
	}
	p := env.Policy
	if p.JTI != jti || p.Device != b.state.DeviceID || p.Registration != b.state.RegistrationID || p.Seq < 0 {
		return nil, errors.New("policy identity/jti")
	}
	issued, e := time.Parse(time.RFC3339Nano, p.Issued)
	if e != nil || !serverTimeMs.MatchString(p.Issued) {
		return nil, errors.New("issued_at")
	}
	server, e := time.Parse(time.RFC3339Nano, env.ServerTime)
	if e != nil || !serverTimeMs.MatchString(env.ServerTime) || !server.Equal(issued) {
		return nil, errors.New("server_time")
	}
	expiry, e := time.Parse(time.RFC3339Nano, p.Expires)
	if e != nil || !serverTimeMs.MatchString(p.Expires) {
		return nil, errors.New("expires_at")
	}
	life := expiry.Sub(server)
	if life < 60*time.Second || life > 3600*time.Second || life <= time.Since(start) {
		return nil, errors.New("expired policy")
	}
	b.mu.Lock()
	if p.Seq < b.high.Policy {
		b.mu.Unlock()
		return nil, errors.New("policy replay")
	}
	if p.Seq > b.high.Policy {
		b.high.TargetDigest = ""
	}
	if p.Target != nil {
		if !digestPattern.MatchString(p.Target.Digest) || (b.high.TargetDigest != "" && b.high.TargetDigest != p.Target.Digest) {
			b.mu.Unlock()
			return nil, errors.New("policy sequence target conflict")
		}
		b.high.TargetDigest = p.Target.Digest
	}
	b.high.Policy = p.Seq
	e = b.control.save("highwater.json", &b.high)
	b.mu.Unlock()
	if e != nil {
		return nil, e
	}
	if p.Target == nil || p.Withheld != nil {
		return nil, nil
	}
	t := p.Target
	raw, e := canonicalB64(t.Manifest)
	if e != nil {
		return nil, e
	}
	m, d, e := verifyRuntimeManifest(raw, t.Signature, b.trust)
	if e != nil {
		return nil, e
	}
	var hdr struct {
		Kid string `json:"kid"`
	}
	parts := strings.Split(t.Signature, ".")
	hb, _ := canonicalB64(parts[0])
	_ = json.Unmarshal(hb, &hdr)
	if !uuidAny.MatchString(t.ReleaseID) || d != t.Digest || t.Product != m.Product || t.Version != m.Version || t.KeyID != hdr.Kid || t.UpdateProtocol != m.UpdateProtocol || !sameJSON(t.StateFormat, m.StateFormat) || !sameJSON(t.UpgradeFromMin, m.UpgradeFromMin) {
		return nil, errors.New("policy manifest summary mismatch")
	}
	var found bool
	var art runtimeArtifact
	for _, a := range m.Artifacts {
		if a.OS == "linux" && a.Arch == runtime.GOARCH {
			art = a
			found = true
		}
	}
	if !found || !sameJSON(t.Artifact.runtimeArtifact, art) {
		return nil, errors.New("policy platform/artifact mismatch")
	}
	if t.Artifact.URL == nil {
		return nil, errors.New("artifact_url_missing")
	}
	if e = validateArtifactURL(*t.Artifact.URL, b.cfg.Repository, art.Name, true); e != nil {
		return nil, e
	}
	b.mu.Lock()
	current, highest := b.j.Current, b.j.Highest
	highestDigest := b.j.HighestDigest
	b.mu.Unlock()
	cm, _, e := verifyRuntimeManifest(current.Manifest, current.Signature, b.trust)
	if e != nil {
		return nil, e
	}
	if e = compatibleUpgrade(m, cm.Version, "", current.Digest, d); e != nil {
		return nil, e
	}
	if highest != "" {
		if e = compatibleUpgrade(m, highest, "", highestDigest, d); e != nil {
			return nil, e
		}
	}
	return &policyGrant{Policy: p, Manifest: m, Ref: releaseRef{d, raw, t.Signature}, Artifact: art, Deadline: start.Add(life)}, nil
}
func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
func (b *managedBroker) report() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.high.Report == math.MaxInt64 {
		return errors.New("report sequence exhausted")
	}
	b.high.Report++
	// Reserve the sequence before producing an immutable report. A crash can skip it.
	if e := b.control.save("highwater.json", &b.high); e != nil {
		return e
	}
	id, e := newUUIDv4()
	if e != nil {
		return e
	}
	m, _, e := verifyRuntimeManifest(b.j.Current.Manifest, b.j.Current.Signature, b.trust)
	if e != nil {
		return e
	}
	var target any
	var seq any
	var attempt any
	var errBody any
	if b.j.Target.Digest != "" {
		tm, _, e := verifyRuntimeManifest(b.j.Target.Manifest, b.j.Target.Signature, b.trust)
		if e != nil {
			return e
		}
		target = map[string]any{"version": tm.Version, "manifest_sha256": b.j.Target.Digest}
		seq = b.j.PolicySeq
		attempt = b.j.Attempt
	}
	phase := b.j.Phase
	if phase == "rollback" || phase == "repair_required" {
		phase = "failed"
	}
	if phase == "failed" || phase == "rolled_back" {
		errBody = map[string]any{"code": "local_update_failed", "message": textField(b.j.Error, 500)}
	}
	body, e := marshal(map[string]any{"report_id": id, "report_seq": b.high.Report, "occurred_at": time.Now().UTC().Format("2006-01-02T15:04:05Z"), "product": "tam-edge-runtime", "current": map[string]any{"version": m.Version, "source_commit": m.SourceCommit, "os": "linux", "arch": runtime.GOARCH, "update_protocol": 1, "state_format": 1}, "target": target, "policy_seq": seq, "phase": phase, "attempt_id": attempt, "error": errBody})
	if e != nil {
		return e
	}
	terminal := phase == "committed" || phase == "failed" || phase == "rolled_back"
	if len(b.high.Outbox) >= 500 {
		i := -1
		for n, r := range b.high.Outbox {
			if !r.Terminal {
				i = n
				break
			}
		}
		if i < 0 {
			i = 0
		}
		b.high.Outbox = append(b.high.Outbox[:i], b.high.Outbox[i+1:]...)
		b.high.Dropped++
	}
	b.high.Outbox = append(b.high.Outbox, reportEvent{id, body, terminal})
	return b.control.save("highwater.json", &b.high)
}
func (b *managedBroker) flushReports(ctx context.Context) error {
	for n := 0; n < 8; n++ {
		b.mu.Lock()
		if len(b.high.Outbox) == 0 {
			b.mu.Unlock()
			return nil
		}
		r := b.high.Outbox[0]
		b.mu.Unlock()
		data, _, e := b.signed(ctx, "POST", "/update-reports", r.Body)
		if e != nil {
			return e
		}
		var ack struct {
			Result   string `json:"result"`
			ID       string `json:"report_id"`
			Outcome  string `json:"outcome"`
			Received string `json:"received_at"`
		}
		if closedJSON(data, &ack) != nil || ack.ID != r.ID || (ack.Result != "accepted" && ack.Result != "duplicate") || (ack.Outcome != "applied" && ack.Outcome != "stale") || !serverTimeMs.MatchString(ack.Received) {
			return errors.New("report ACK refused")
		}
		b.mu.Lock()
		b.high.Outbox = b.high.Outbox[1:]
		e = b.control.save("highwater.json", &b.high)
		b.mu.Unlock()
		if e != nil {
			return e
		}
	}
	return nil
}
