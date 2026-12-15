package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// Heartbeat sender of the test client (F10 contract §9): heartbeat records
// are created in the durable spool, sent fresh-first, and deleted only on
// a final per-record status. See the S4 implementation design.

const (
	maxInt53          = 1<<53 - 1
	inactiveRetry     = 5 * time.Minute
	statusProbeEvery  = 15 * time.Minute
	defaultInterval   = 60 * time.Second
	heartbeatJitter   = 5 * time.Second
	corruptMemberName = "test_corrupt_record"
)

type heartbeatRecord struct {
	ID         string        `json:"id"`
	Type       string        `json:"type"`
	Schema     int           `json:"schema"`
	OccurredAt string        `json:"occurred_at"`
	Body       heartbeatBody `json:"body"`
}

type heartbeatBody struct {
	Seq           uint64            `json:"seq"`
	AgentVersion  string            `json:"agent_version"`
	RolesActive   []string          `json:"roles_active"`
	UptimeSeconds int64             `json:"uptime_seconds"`
	Clock         heartbeatClock    `json:"clock"`
	Host          hostInfo          `json:"host"`
	Addresses     []reportedAddress `json:"addresses"`
	Spool         spoolStats        `json:"spool"`
	Corrupt       *bool             `json:"test_corrupt_record,omitempty"`
}

type heartbeatClock struct {
	OffsetMs      int64  `json:"offset_ms"`
	UncertaintyMs *int64 `json:"uncertainty_ms"`
}

// checkHeartbeat applies the closed-schema bounds the server enforces
// (C7) to a record about to be written; a failure is a client bug.
func checkHeartbeat(r *heartbeatRecord) error {
	b := r.Body
	switch {
	case !uuidV4.MatchString(r.ID):
		return errors.New("id is not a UUID v4")
	case b.Seq > maxInt53 || b.UptimeSeconds < 0 || b.UptimeSeconds > maxInt53:
		return errors.New("seq or uptime out of range")
	case b.Clock.OffsetMs > maxClockMs || b.Clock.OffsetMs < -maxClockMs:
		return errors.New("clock offset out of range")
	case b.Clock.UncertaintyMs != nil && (*b.Clock.UncertaintyMs < 0 || *b.Clock.UncertaintyMs > maxClockMs):
		return errors.New("clock uncertainty out of range")
	case len(b.Addresses) > maxAddresses:
		return errors.New("too many addresses")
	case textField(b.AgentVersion, 64) != b.AgentVersion:
		return errors.New("agent_version invalid")
	}
	for _, n := range []uint64{b.Spool.PendingRecords, b.Spool.PendingBytes, b.Spool.DroppedOverflow, b.Spool.DroppedRejected, b.Spool.DroppedExpired} {
		if n > maxInt53 {
			return errors.New("spool counter out of range")
		}
	}
	_, err := parseRecordTime(r.OccurredAt)
	return err
}

// telemetryTimeout bounds one telemetry request; above the intake's 30 s
// HTTP context expiry so that its 503 is seen rather than a client timeout.
// A variable only so that tests can shorten it.
var telemetryTimeout = 40 * time.Second

// heartbeatFaults are test-only fault injections (contract §9).
type heartbeatFaults struct {
	offline, dropResponse, crashAfterSend, duplicateSend bool
}

type sender struct {
	brokerPost func(context.Context, []byte) exchange
	version    string
	key        ed25519.PrivateKey
	st         *clientState
	spool      *spool
	clock      *clockState
	client     *http.Client
	audience   string // telemetry URL
	mfp        string
	log        io.Writer
	mono       func() time.Duration
	random     func(int64) int64
	sleep      func(context.Context, time.Duration) error
	host       func() hostInfo
	addrs      func() []reportedAddress
	exit       func(int)
	faults     heartbeatFaults
	// resendPace is the minimum time between the end of a request and the
	// clock_skew resend that follows it (0: immediately). The telemetry
	// scheduler sets its pace here: the managed broker refuses a second
	// batch request within one second.
	resendPace time.Duration

	fresh          string // newest record created by this process
	followUpDone   bool
	conflictLogged bool
	results        []recordResult
}

func (s *sender) logf(format string, args ...any) {
	fmt.Fprintf(s.log, "%s heartbeat: %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

// createHeartbeat writes one new record to the spool and makes it the
// fresh record. corrupt adds a body member the server refuses (test only).
func (s *sender) createHeartbeat(corrupt bool) (spoolEntry, error) {
	reading := s.clock.read()
	build := func(seq uint64, stats spoolStats) (string, int64, []byte, error) {
		id, err := newUUIDv4()
		if err != nil {
			return "", 0, nil, err
		}
		rec := heartbeatRecord{
			ID: id, Type: "heartbeat", Schema: 1, OccurredAt: formatRecordTime(reading.correctedMs),
			Body: heartbeatBody{
				Seq: seq, AgentVersion: s.agentVersion(), RolesActive: []string{},
				UptimeSeconds: int64(s.mono() / time.Second),
				Clock:         heartbeatClock{OffsetMs: reading.offsetMs, UncertaintyMs: reading.uncertainty},
				Host:          s.host(), Addresses: s.addrs(), Spool: stats,
			},
		}
		if corrupt {
			t := true
			rec.Body.Corrupt = &t
		}
		if err := checkHeartbeat(&rec); err != nil {
			return "", 0, nil, fmt.Errorf("refusing to write an invalid heartbeat: %w", err)
		}
		data, err := marshal(rec)
		if err != nil {
			return "", 0, nil, err
		}
		data, err = canonicalJSON(data)
		return id, reading.correctedMs, data, err
	}
	e, err := s.spool.add(reading.correctedMs, !corrupt, build)
	if err != nil {
		return e, err
	}
	if !corrupt {
		s.fresh = e.id
	}
	sync := "unsynchronised"
	if reading.uncertainty != nil {
		sync = fmt.Sprintf("offset %d ms, uncertainty %d ms", reading.offsetMs, *reading.uncertainty)
	}
	s.logf("created record %s (local sequence %d, occurred_at %s, clock %s)", e.id, e.seq, e.occurredAt, sync)
	return e, nil
}

// exchange is one HTTP request/answer with the times used for sampling.
type exchange struct {
	status   int
	header   http.Header
	body     []byte
	err      error
	sendWall time.Time
	sendMono time.Duration
	recvMono time.Duration
}

func (s *sender) post(ctx context.Context, body []byte, proof string) exchange {
	if s.brokerPost != nil {
		return s.brokerPost(ctx, body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.audience+"/batches", bytes.NewReader(body))
	if err != nil {
		return exchange{err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "TAM-Edge "+proof)
	if s.faults.crashAfterSend {
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					s.logf("fault injection: the request was written; exiting before the answer")
					s.exit(exitIncomplete)
				}
			},
		}))
	}
	ex := exchange{sendWall: s.clock.wall(), sendMono: s.mono()}
	res, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, errRedirect) {
			ex.err = errRedirect
		} else {
			ex.err = err
		}
		return ex
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		ex.err = errRedirect
		return ex
	}
	ex.body, ex.err = readBody(res.Body)
	ex.recvMono = s.mono()
	ex.status, ex.header = res.StatusCode, res.Header
	return ex
}

// sendBatch sends one batch of the heartbeat spool (twice concurrently with
// --duplicate-send) and classifies the answer. clock_skew learns the offset
// and resends once.
func (s *sender) sendBatch(ctx context.Context, batch []spoolEntry) (answer, error) {
	var records [][]byte
	var ids []string
	for _, e := range batch {
		data, err := s.spool.readRecord(e)
		if err != nil {
			return answer{}, err
		}
		records = append(records, data)
		ids = append(ids, e.id)
	}
	return s.sendRecords(ctx, ids, records, s.settleSpool)
}

// settleSpool removes the heartbeat spool records with a final status and
// drops and counts the rejected ones.
func (s *sender) settleSpool(final, rejected []string) error {
	if err := s.spool.removeFinal(final); err != nil {
		return err
	}
	return s.spool.dropRejected(rejected)
}

// sendRecords sends stored records (ids in the same order) as one batch
// through the sender's transport and applies a final answer with settle
// (records with a final status, rejected records).
func (s *sender) sendRecords(ctx context.Context, ids []string, records [][]byte, settle func(final, rejected []string) error) (answer, error) {
	unsynced := false
	for _, data := range records {
		unsynced = unsynced || recordUnsynchronised(data)
	}
	for skewRetried := false; ; skewRetried = true {
		batchID, err := newUUIDv4()
		if err != nil {
			return answer{}, err
		}
		body := batchBody(batchID, records)
		copies := 1
		if s.faults.duplicateSend {
			copies = 2
		}
		exchanges := make([]exchange, copies)
		var wg sync.WaitGroup
		for i := range exchanges {
			jti, err := newUUIDv4()
			if err != nil {
				return answer{}, err
			}
			iat := s.clock.read().correctedMs / 1000
			if skewRetried {
				// Intake host time is only a signing correction. Keep an
				// existing PostgreSQL sample and all record times intact.
				iat = s.clock.coarseTimeMs() / 1000
			}
			var proof string
			if s.brokerPost == nil {
				proof, err = telemetryProof(s.key, s.st.KeyThumbprint, s.audience, body, iat, jti, s.mfp)
			}
			if err != nil {
				return answer{}, err
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				exchanges[i] = s.post(ctx, body, proof)
			}()
		}
		wg.Wait()

		if s.faults.dropResponse {
			s.logf("fault injection: the answer to batch %s (%d record(s)) was discarded; the records stay in the spool", batchID, len(ids))
			return answer{class: classUnknown, detail: "answer discarded (fault injection)"}, nil
		}
		var chosen answer
		for i, ex := range exchanges {
			a := classify(ex.status, ex.header, ex.body, ex.err, batchID, ids)
			s.logAnswer(batchID, ids, a)
			if a.class == classFinal {
				if err := s.apply(a.response, ex, unsynced, settle); err != nil {
					return answer{}, err
				}
			}
			if i == 0 || (a.class == classFinal && chosen.class != classFinal) {
				chosen = a
			}
		}
		if chosen.class != classClockSkew {
			return chosen, nil
		}
		if skewRetried {
			chosen.class = classNotStored
			return chosen, nil
		}
		if !s.clock.learnCoarse(chosen.serverMs) {
			chosen.class, chosen.detail = classRefused, "clock_skew with a server time beyond the supported offset"
			return chosen, nil
		}
		s.logf("clock skew: learned the intake time; resending batch with the same %d record(s) once", len(ids))
		if s.resendPace > 0 {
			if err := s.sleep(ctx, s.resendPace); err != nil {
				return answer{class: classUnknown, detail: err.Error()}, err
			}
		}
	}
}

func (s *sender) logAnswer(batchID string, ids []string, a answer) {
	what := fmt.Sprintf("batch %s (%d record(s), first %s)", batchID, len(ids), ids[0])
	switch a.class {
	case classFinal:
		counts := map[string]int{}
		for _, r := range a.response.results {
			counts[r.Status]++
		}
		s.logf("%s: HTTP 200, registration %s, results %v", what, a.response.registrationStatus, counts)
	case classUnknown:
		s.logf("%s: outcome unknown (%s%s): the batch may have been stored; the same records will be retried", what, statusText(a), a.detail)
	case classNotStored:
		s.logf("%s: not stored by this request (%s%s): the same records will be retried", what, statusText(a), a.code)
	default:
		s.logf("%s: %s (%s%s %s)", what, a.class, statusText(a), a.code, a.detail)
	}
}

func statusText(a answer) string {
	if a.status == 0 {
		return ""
	}
	return fmt.Sprintf("HTTP %d ", a.status)
}

// apply settles records with a final status (settle), learns the clock and,
// after the first synchronisation caused by an answer for an unsynchronised
// record, creates one synchronised heartbeat to be sent next.
func (s *sender) apply(r *batchResponse, ex exchange, unsynced bool, settle func(final, rejected []string) error) error {
	var final, rejected []string
	for _, res := range r.results {
		if res.Status == "rejected" {
			rejected = append(rejected, res.ID)
			s.logf("record %s rejected (%s): not stored by the server; dropped and counted", res.ID, res.Code)
		} else {
			final = append(final, res.ID)
			if res.Status == "quarantined" {
				s.logf("record %s quarantined (%s)", res.ID, res.Code)
			}
		}
		s.results = append(s.results, res)
	}
	if err := settle(final, rejected); err != nil {
		return err
	}
	if r.registrationStatus == "conflicted" && !s.conflictLogged {
		s.conflictLogged = true
		s.logf("warning: the server marks this registration as conflicted (possible clone); heartbeats are stored but not used for connectivity")
	}
	if !s.clock.observe(r.serverMs, ex.sendWall, ex.sendMono, ex.recvMono) {
		s.logf("warning: the clock sample of this answer is outside the supported range and was not used")
	}
	if unsynced && s.clock.synchronised() && !s.followUpDone && !s.faults.offline {
		s.followUpDone = true
		if _, err := s.createHeartbeat(false); err != nil {
			return err
		}
	}
	return nil
}

// recordUnsynchronised reports clock.uncertainty_ms == null in a record.
func recordUnsynchronised(data []byte) bool {
	var r struct {
		Body struct {
			Clock struct {
				Uncertainty json.RawMessage `json:"uncertainty_ms"`
			} `json:"clock"`
		} `json:"body"`
	}
	return json.Unmarshal(data, &r) == nil && string(r.Body.Clock.Uncertainty) == "null"
}

// sendAll sends the fresh record and then the backlog until the spool is
// empty or an answer stops the attempt (returned).
func (s *sender) sendAll(ctx context.Context) (answer, error) {
	maxRecords := maxBatchRecords
	for {
		if err := s.spool.expire(s.clock.read().correctedMs); err != nil {
			return answer{}, err
		}
		batches := s.spool.plan(s.fresh, maxRecords)
		if len(batches) == 0 {
			return answer{class: classFinal}, nil
		}
		a, err := s.sendBatch(ctx, batches[0])
		if err != nil {
			return a, err
		}
		switch {
		case a.class == classFinal:
			continue
		case a.class == classTooLarge && len(batches[0]) > 1:
			maxRecords = max(1, len(batches[0])/2)
			s.logf("payload too large: sending at most %d record(s) per batch", maxRecords)
			continue
		case a.class == classTooLarge:
			a.class, a.detail = classRefused, "a single record is too large for the intake"
		}
		return a, nil
	}
}

func (s *sender) printResults(w io.Writer) error {
	results := s.results
	if results == nil {
		results = []recordResult{}
	}
	return printJSON(w, map[string]any{"results": results, "spool": s.spool.stats()})
}

// --- commands ---

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// heartbeatEnv is what the commands need besides the options; tests
// replace parts of it.
type heartbeatEnv struct {
	wall   func() time.Time
	mono   func() time.Duration
	sleep  func(context.Context, time.Duration) error
	random func(int64) int64
	host   func() hostInfo
	addrs  func() []reportedAddress
	exit   func(int)
	log    io.Writer
}

func defaultHeartbeatEnv(o options) heartbeatEnv {
	start := time.Now()
	return heartbeatEnv{
		wall:   func() time.Time { return time.Now().Add(o.skew) },
		mono:   func() time.Duration { return time.Since(start) },
		sleep:  sleepContext,
		random: cryptoRandom,
		host:   localHost,
		addrs:  func() []reportedAddress { return collectAddresses(localInterfaces()) },
		exit:   os.Exit,
		log:    os.Stderr,
	}
}

// openHeartbeat loads an enrolled identity, resolves the telemetry URL and
// opens the spool. The returned stateDir holds the lock.
func openHeartbeat(o options, env heartbeatEnv, needURL bool) (*stateDir, *sender, error) {
	dir, err := openStateDir(o.stateDir)
	if err != nil {
		return nil, nil, fail(exitLocal, "%v", err)
	}
	key, st, err := dir.load(o.server)
	if errors.Is(err, errNoState) {
		dir.Close()
		return nil, nil, fail(exitLocal, "no client state in %s; enroll first", o.stateDir)
	}
	if err != nil {
		dir.Close()
		return nil, nil, fail(exitLocal, "%v", err)
	}
	switch st.Status {
	case statusEnrolled:
	case statusRevoked:
		dir.Close()
		return nil, nil, fail(exitRevoked, "registration %s was revoked; this client sends no heartbeats for it and never re-enrolls automatically", st.RegistrationID)
	default:
		dir.Close()
		return nil, nil, fail(exitLocal, "this client is not enrolled (status %s); heartbeats need an enrolled registration", st.Status)
	}
	sp, err := openSpool(dir.path, st, true)
	if err != nil {
		dir.Close()
		return nil, nil, fail(exitLocal, "%v", err)
	}
	s := &sender{
		key: key, st: st, spool: sp, clock: newClockState(env.wall, env.mono),
		mfp: currentFingerprint(st), log: env.log, mono: env.mono, random: env.random, sleep: env.sleep,
		host: env.host, addrs: env.addrs, exit: env.exit,
		faults: heartbeatFaults{offline: o.offline, dropResponse: o.dropResponse, crashAfterSend: o.crashAfterSend, duplicateSend: o.duplicateSend},
	}
	if sp.cleaned > 0 {
		s.logf("removed %d unfinished temporary spool file(s) left by an interrupted write", sp.cleaned)
	}
	if needURL {
		if err := s.connect(o, env.wall); err != nil {
			dir.Close()
			return nil, nil, err
		}
	}
	return dir, s, nil
}

// connect resolves the telemetry URL and prepares its HTTP client.
func (s *sender) connect(o options, now func() time.Time) error {
	url, err := telemetryURL(o, s.st.Audience, now)
	if err != nil {
		return err
	}
	t, err := newTransport(url, o.caFile, o.insecureHTTP, now)
	if err != nil {
		return fail(exitLocal, "telemetry URL %s: %v", url, err)
	}
	t.http.Timeout = telemetryTimeout
	if o.crashAfterSend {
		// WroteRequest runs before Transport flushes its write buffer. Avoid
		// retaining a small fault-test request there when the callback exits.
		t.http.Transport.(*http.Transport).WriteBufferSize = 1
	}
	s.client, s.audience = t.http, url
	s.logf("telemetry URL %s", url)
	return nil
}

// telemetryURL is --ingest, or the telemetry entry of the server metadata.
func telemetryURL(o options, server string, now func() time.Time) (string, error) {
	if o.ingest != "" {
		return o.ingest, nil
	}
	t, err := newTransport(server, o.caFile, o.insecureHTTP, now)
	if err != nil {
		return "", fail(exitLocal, "%v", err)
	}
	m, err := t.meta()
	if err != nil {
		return "", fail(exitIncomplete, "cannot read the server metadata to find the telemetry URL: %v", err)
	}
	if m.Telemetry == nil {
		return "", fail(exitLocal, "telemetry is not configured on the server (no telemetry entry in %s metadata)", server)
	}
	if !contains(m.Telemetry.Formats, 1) || !contains(m.Telemetry.RequestSigning, 1) {
		return "", fail(exitLocal, "the telemetry intake does not offer batch format 1 and request signing 1")
	}
	return m.Telemetry.URL, nil
}

func heartbeatOnce(o options, env heartbeatEnv, stdout io.Writer) error {
	if o.interval != defaultInterval {
		return fail(exitLocal, "--interval applies to \"heartbeat run\" only")
	}
	dir, s, err := openHeartbeat(o, env, !o.offline)
	if err != nil {
		return err
	}
	defer dir.Close()
	for i := 0; i < o.corruptRecords; i++ {
		if _, err := s.createHeartbeat(true); err != nil {
			return fail(exitLocal, "%v", err)
		}
	}
	if _, err := s.createHeartbeat(false); err != nil {
		return fail(exitLocal, "%v", err)
	}
	if o.offline {
		s.logf("offline: records kept in the spool, nothing sent")
		return s.printResults(stdout)
	}
	ctx := context.Background()
	start := s.mono()
	for attempt := 0; ; attempt++ {
		a, err := s.sendAll(ctx)
		if err != nil {
			s.printResults(stdout)
			return fail(exitLocal, "%v", err)
		}
		switch a.class {
		case classFinal:
			return s.printResults(stdout)
		case classRevoked:
			s.printResults(stdout)
			return fail(exitRevoked, "registration revoked (%s); sending stopped, %d record(s) kept in the spool. The client never re-enrolls automatically", a.detail, len(s.spool.entries))
		case classInactive:
			s.printResults(stdout)
			return fail(exitSuspended, "the device or its customer is archived (%s); %d record(s) kept. Run again after it is reactivated", a.detail, len(s.spool.entries))
		case classRefused:
			s.printResults(stdout)
			return fail(exitSuspended, "the intake refused the request (%s%s %s); %d record(s) kept and not resent by this run. This is a client or configuration problem", statusText(a), a.code, a.detail, len(s.spool.entries))
		}
		if o.dropResponse {
			s.printResults(stdout)
			return fail(exitIncomplete, "answer discarded (fault injection); %d record(s) kept in the spool", len(s.spool.entries))
		}
		wait := telemetryBackoff(attempt, a.retryAfter, s.random)
		if s.mono()-start+wait > o.retryFor {
			s.printResults(stdout)
			return fail(exitIncomplete, "no final answer yet (%s); %d record(s) kept in the spool. Run again to retry the same records", a.class, len(s.spool.entries))
		}
		s.logf("retrying in %s", wait.Round(time.Millisecond))
		if err := s.sleep(ctx, wait); err != nil {
			return fail(exitIncomplete, "%v", err)
		}
	}
}

func heartbeatRun(ctx context.Context, o options, env heartbeatEnv) error {
	if o.interval < time.Second {
		return fail(exitLocal, "--interval must be at least 1s")
	}
	if o.dropResponse || o.crashAfterSend || o.corruptRecords > 0 {
		return fail(exitLocal, "--drop-response, --crash-after-send and --corrupt-record apply to \"heartbeat once\" only")
	}
	// The telemetry URL is resolved when the first send is due, so that
	// heartbeats are recorded even while the server cannot be reached.
	dir, s, err := openHeartbeat(o, env, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	var probe *transport
	if !o.offline {
		if probe, err = newTransport(s.st.Audience, o.caFile, o.insecureHTTP, env.wall); err != nil {
			return fail(exitLocal, "%v", err)
		}
	}
	jitter := min(heartbeatJitter, o.interval/4)
	nextInterval := func() time.Duration {
		return o.interval - jitter + time.Duration(s.random(int64(2*jitter)+1))
	}

	var sendAt, nextProbe time.Duration // monotonic times
	pending := false                    // records wait for an attempt
	attempt := 0
	statusProbe := func() error {
		err := signedStatus(dir, probe, s.key, s.st, func() time.Time { return env.wall() }, io.Discard, 0)
		var e *exitError
		switch {
		case err == nil:
			s.logf("registration status: %s", "valid")
		case errors.As(err, &e) && e.code == exitIncomplete:
			s.logf("registration status request failed (%v); continuing", err)
		case errors.As(err, &e) && e.code == exitSuspended:
			s.logf("registration status: device or customer archived; sending paused, retry in %s", inactiveRetry)
			sendAt = s.mono() + inactiveRetry
		default:
			return err
		}
		return nil
	}
	if probe != nil {
		if err := statusProbe(); err != nil {
			return err
		}
		nextProbe = s.mono() + statusProbeEvery
	}

	nextHeartbeat := s.mono()
	for {
		now := s.mono()
		if now >= nextHeartbeat {
			if _, err := s.createHeartbeat(false); err != nil {
				return fail(exitLocal, "%v", err)
			}
			pending = true
			nextHeartbeat = now + nextInterval()
		}
		if probe != nil && now >= nextProbe {
			if err := statusProbe(); err != nil {
				return err
			}
			nextProbe = now + statusProbeEvery
		}
		if !o.offline && pending && now >= sendAt && s.client == nil {
			var e *exitError
			if err := s.connect(o, env.wall); errors.As(err, &e) && e.code == exitIncomplete {
				wait := telemetryBackoff(attempt, 0, s.random)
				attempt++
				s.logf("%v; retrying in %s", err, wait.Round(time.Millisecond))
				sendAt = s.mono() + wait
			} else if err != nil {
				return err
			}
		}
		if !o.offline && pending && now >= sendAt && s.client != nil {
			a, err := s.sendAll(ctx)
			if err != nil && ctx.Err() == nil {
				return fail(exitLocal, "%v", err)
			}
			switch a.class {
			case classFinal:
				pending, attempt, sendAt = false, 0, 0
			case classRevoked:
				return fail(exitRevoked, "registration revoked (%s); sending stopped, %d record(s) kept in the spool", a.detail, len(s.spool.entries))
			case classRefused:
				return fail(exitSuspended, "the intake refused the request (%s%s %s); %d record(s) kept. This is a client or configuration problem", statusText(a), a.code, a.detail, len(s.spool.entries))
			case classInactive:
				s.logf("device or customer archived; sending paused, retry in %s (heartbeats are still recorded)", inactiveRetry)
				sendAt = s.mono() + inactiveRetry
			default:
				wait := telemetryBackoff(attempt, a.retryAfter, s.random)
				attempt++
				s.logf("retrying in %s", wait.Round(time.Millisecond))
				sendAt = s.mono() + wait
			}
		}
		if ctx.Err() != nil {
			s.logf("stopping; %d record(s) kept in the spool", len(s.spool.entries))
			return nil
		}
		wake := nextHeartbeat
		if probe != nil && nextProbe < wake {
			wake = nextProbe
		}
		if !o.offline && pending && sendAt < wake {
			wake = sendAt
		}
		if err := s.sleep(ctx, max(0, wake-s.mono())); err != nil {
			s.logf("stopping; %d record(s) kept in the spool", len(s.spool.entries))
			return nil
		}
	}
}

func spoolStatus(o options, stdout io.Writer) error {
	dir, err := openStateDir(o.stateDir)
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	defer dir.Close()
	_, st, err := dir.load(o.server)
	if errors.Is(err, errNoState) {
		return fail(exitLocal, "no client state in %s", o.stateDir)
	}
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	sp, err := openSpool(dir.path, st, false)
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	out := map[string]any{
		"registration_id": st.RegistrationID, "spool": sp.stats(),
		"next_sequence": sp.meta.NextSequence, "heartbeat_seq": sp.meta.HeartbeatSeq,
	}
	if o.list {
		list := []map[string]any{}
		for _, e := range sp.entries {
			data, err := sp.readRecord(e)
			if err != nil {
				return fail(exitLocal, "%v", err)
			}
			list = append(list, map[string]any{"sequence": e.seq, "id": e.id, "occurred_at": e.occurredAt, "bytes": e.size, "sha256": recordSHA256(data)})
		}
		out["records"] = list
	}
	return printJSON(stdout, out)
}

// signalContext is cancelled by SIGINT or SIGTERM.
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func (s *sender) agentVersion() string {
	if s.version != "" {
		return s.version
	}
	return agentVersion
}
