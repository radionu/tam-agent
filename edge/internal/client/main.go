// Command tam-edge-testclient is the minimal F04 test client of the TAM
// edge protocol: it enrolls with a one-time token, keeps its own Ed25519
// key, sends signed registration requests and can simulate faults for
// tests. It is not the TAM agent: it installs nothing and collects nothing.
package client

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

const agentVersion = "tam-edge-testclient/0.2.0"

// Exit codes.
const (
	exitOK         = 0
	exitLocal      = 1 // usage, local state or configuration problem
	exitRefused    = 2 // definitive refusal by the server
	exitIncomplete = 3 // no definitive answer yet; run again to resume
	exitRevoked    = 4 // registration revoked: never re-enroll automatically
	exitSuspended  = 5 // device or customer archived: operator action needed
	exitInvalid    = 6 // invalid or inconsistent success answer: answer not saved, identity unchanged
)

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &exitError{code: code, msg: fmt.Sprintf(format, args...)}
}

func Main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout)
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "error:", err)
	var e *exitError
	if errors.As(err, &e) {
		os.Exit(e.code)
	}
	os.Exit(exitLocal)
}

const usage = `usage: tam-edge-testclient <command> [options]

commands:
  meta    --server URL                       show server metadata and check the URL
  enroll  --server URL --state-dir DIR       enroll (token from --token-file or stdin)
  status  --server URL --state-dir DIR       signed registration request
  reset   --state-dir DIR --confirm          delete the key, state and heartbeat spool of this client
  heartbeat once --state-dir DIR             create one heartbeat and send the spool
  heartbeat run  --state-dir DIR             send a heartbeat every --interval (default 60s)
  spool status   --state-dir DIR [--list]    show the heartbeat spool (no network)

common options: --ca-file FILE, --insecure-http (loopback test servers only)
heartbeat options: --server URL (default: the enrolled server), --ingest URL (tests;
  default: the telemetry URL from the server metadata), --retry-for D (once)
`

type options struct {
	server, stateDir, caFile, tokenFile, machineIDFile string
	insecureHTTP, dropResponse, confirm                bool
	retryFor                                           time.Duration
	skew                                               time.Duration
	counterRewind                                      uint64

	// heartbeat and spool
	ingest                                       string
	interval                                     time.Duration
	offline, crashAfterSend, duplicateSend, list bool
	corruptRecords                               int
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return fail(exitLocal, "%s", usage)
	}
	if err := platformSupported(); err != nil {
		return fail(exitLocal, "%v", err)
	}

	cmd, rest := args[0], args[1:]
	if (cmd == "heartbeat" || cmd == "spool") && len(rest) > 0 {
		cmd, rest = cmd+" "+rest[0], rest[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o options
	fs.StringVar(&o.server, "server", "", "edge API URL, e.g. https://tam.example.com/api/edge/v1")
	fs.StringVar(&o.stateDir, "state-dir", "", "client state directory")
	fs.StringVar(&o.caFile, "ca-file", "", "extra trusted CA certificate (PEM)")
	fs.BoolVar(&o.insecureHTTP, "insecure-http", false, "allow http:// to a loopback host (tests only)")
	fs.StringVar(&o.tokenFile, "token-file", "", "file containing the enrollment token")
	fs.StringVar(&o.machineIDFile, "machine-id-file", "/etc/machine-id", "machine identifier used for the fingerprint")
	fs.DurationVar(&o.retryFor, "retry-for", 2*time.Minute, "keep retrying network errors and 5xx/429 for this long")
	fs.BoolVar(&o.dropResponse, "drop-response", false, "fault injection: send the enrollment and discard the response")
	fs.DurationVar(&o.skew, "skew", 0, "fault injection: shift the local clock (e.g. -20m)")
	fs.Uint64Var(&o.counterRewind, "counter-rewind", 0, "fault injection: move the request counter back (clone simulation)")
	fs.BoolVar(&o.confirm, "confirm", false, "confirm reset")
	fs.StringVar(&o.ingest, "ingest", "", "telemetry URL override for tests (default: from the server metadata)")
	fs.DurationVar(&o.interval, "interval", defaultInterval, "heartbeat run: interval between heartbeats")
	fs.BoolVar(&o.offline, "offline", false, "fault injection: create and spool heartbeats, send nothing")
	fs.BoolVar(&o.crashAfterSend, "crash-after-send", false, "fault injection: exit as soon as the first request is written")
	fs.BoolVar(&o.duplicateSend, "duplicate-send", false, "fault injection: send every batch twice concurrently")
	fs.IntVar(&o.corruptRecords, "corrupt-record", 0, "fault injection: add N invalid records (quarantined by the server)")
	fs.BoolVar(&o.list, "list", false, "spool status: list the pending records")
	if err := fs.Parse(rest); err != nil {
		return fail(exitLocal, "%v\n%s", err, usage)
	}
	if fs.NArg() != 0 {
		return fail(exitLocal, "unexpected arguments %v (the token is never accepted on the command line)\n%s", fs.Args(), usage)
	}

	machineIDFile = o.machineIDFile
	now := func() time.Time { return time.Now().Add(o.skew) }

	switch cmd {
	case "meta":
		t, err := newTransport(o.server, o.caFile, o.insecureHTTP, now)
		if err != nil {
			return fail(exitLocal, "%v", err)
		}
		m, err := t.meta()
		if err != nil {
			return fail(exitIncomplete, "%v", err)
		}
		return printJSON(stdout, m)
	case "enroll":
		return enroll(o, now, stdin, stdout)
	case "status":
		return status(o, now, stdout)
	case "reset":
		return reset(o, stdout)
	case "heartbeat once":
		return heartbeatOnce(o, defaultHeartbeatEnv(o), stdout)
	case "heartbeat run":
		ctx, stop := signalContext()
		defer stop()
		return heartbeatRun(ctx, o, defaultHeartbeatEnv(o))
	case "spool status":
		return spoolStatus(o, stdout)
	default:
		return fail(exitLocal, "unknown command %q\n%s", cmd, usage)
	}
}

func enroll(o options, now func() time.Time, stdin io.Reader, stdout io.Writer) error {
	t, err := newTransport(o.server, o.caFile, o.insecureHTTP, now)
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	dir, err := openStateDir(o.stateDir)
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	defer dir.Close()

	key, st, err := dir.load(o.server)
	switch {
	case errors.Is(err, errNoState):
		if key, st, err = startEnrollment(dir, o, stdin); err != nil {
			return err
		}
	case err != nil:
		return fail(exitLocal, "%v", err)
	default:
		switch st.Status {
		case statusEnrolled:
			return fail(exitLocal, "already enrolled as registration %s; use \"status\"", st.RegistrationID)
		case statusRevoked:
			return fail(exitRevoked, "the registration was revoked; this client never re-enrolls automatically. An administrator must issue a new link; then run \"reset --confirm\" and enroll again")
		case statusFailed:
			return fail(exitRefused, "the earlier enrollment failed (%s). Ask for a new link, run \"reset --confirm\", then enroll again", st.Failure)
		}
		if o.tokenFile != "" {
			return fail(exitLocal, "a pending enrollment exists; it is resumed with its own token and key. Remove --token-file, or run \"reset --confirm\" first")
		}
		fmt.Fprintln(os.Stderr, "resuming the pending enrollment with the same key and request id")
	}

	if _, err := t.meta(); err != nil {
		return fail(exitIncomplete, "%v", err)
	}

	deadline := time.Now().Add(o.retryFor)
	for attempt := 0; ; attempt++ {
		body, err := enrollmentJWS(key, st, now)
		if err != nil {
			return fail(exitLocal, "%v", err)
		}
		res, err := t.do(http.MethodPost, "/enrollments", []byte(body), http.Header{"Content-Type": {"application/jose"}})
		if o.dropResponse {
			return fail(exitIncomplete, "fault injection: the enrollment was sent and its response discarded; run enroll again to recover the same registration")
		}
		if err == nil && res.status != http.StatusTooManyRequests && res.status < 500 {
			return enrollmentAnswer(dir, t, key, st, res, now, stdout)
		}
		if errors.Is(err, errRedirect) {
			return fail(exitRefused, "%v", err)
		}
		reason := fmt.Sprintf("%v", err)
		if err == nil {
			reason = fmt.Sprintf("HTTP %d %s", res.status, describe(res))
		}
		if time.Now().After(deadline) {
			return fail(exitIncomplete, "no definitive answer (%s). The enrollment stays pending; run enroll again later, or use \"status\"", reason)
		}
		wait := backoff(attempt)
		fmt.Fprintf(os.Stderr, "attempt %d failed (%s); retrying in %s\n", attempt+1, reason, wait.Round(time.Millisecond))
		time.Sleep(wait)
	}
}

// startEnrollment reads the token, creates the key and request id and makes
// them durable before anything is sent.
func startEnrollment(dir *stateDir, o options, stdin io.Reader) (ed25519.PrivateKey, *clientState, error) {
	token, err := readToken(o.tokenFile, stdin)
	if err != nil {
		return nil, nil, fail(exitLocal, "%v", err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fail(exitLocal, "%v", err)
	}
	requestID, err := newUUIDv4()
	if err != nil {
		return nil, nil, fail(exitLocal, "%v", err)
	}
	st := &clientState{
		Version:         1,
		Audience:        o.server,
		RequestID:       requestID,
		EnrollmentToken: token,
		Status:          statusPending,
		KeyThumbprint:   thumbprint(key.Public().(ed25519.PublicKey)),
	}
	if err := dir.create(key, st); err != nil {
		return nil, nil, fail(exitLocal, "cannot persist the new key and state: %v", err)
	}
	return key, st, nil
}

func readToken(file string, stdin io.Reader) (string, error) {
	var data []byte
	var err error
	if file != "" {
		data, err = os.ReadFile(file)
	} else {
		fmt.Fprintln(os.Stderr, "paste the enrollment token and press Enter:")
		line, readErr := bufio.NewReader(stdin).ReadString('\n')
		data, err = []byte(line), readErr
		if errors.Is(err, io.EOF) && len(line) > 0 {
			err = nil
		}
	}
	if err != nil {
		return "", fmt.Errorf("cannot read the enrollment token: %v", err)
	}
	token := strings.TrimSpace(string(data))
	return token, validToken(token)
}

func enrollmentJWS(key ed25519.PrivateKey, st *clientState, now func() time.Time) (string, error) {
	hostname, _ := os.Hostname()
	info := &clientInfo{AgentVersion: agentVersion, Hostname: truncate(hostname, 253), OS: runtime.GOOS, Arch: runtime.GOARCH}
	if fp := currentFingerprint(st); fp != "" {
		info.MachineFP = fp
	}
	return signJSON(key,
		enrollHeader{Alg: "EdDSA", Typ: typEnroll, Ver: protocolVersion},
		enrollPayload{
			Aud:             st.Audience,
			RequestID:       st.RequestID,
			EnrollmentToken: st.EnrollmentToken,
			JWK:             jwk{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(key.Public().(ed25519.PublicKey))},
			Iat:             now().Unix() + st.ClockOffsetSeconds,
			Client:          info,
		})
}

func enrollmentAnswer(dir *stateDir, t *transport, key ed25519.PrivateKey, st *clientState, res *response, now func() time.Time, stdout io.Writer) error {
	if res.status == http.StatusOK || res.status == http.StatusCreated {
		r, err := acceptResult(st, res.body)
		if err != nil {
			return err
		}
		if err := markEnrolled(dir, st, r); err != nil {
			return err
		}
		return printJSON(stdout, r)
	}

	code := ""
	if res.err != nil {
		code = res.err.Error
	}
	switch {
	case code == "enrollment_token_used" && res.err.Hint == "use_signed_registration_status":
		fmt.Fprintln(os.Stderr, "the token was used by this client earlier; recovering with a signed registration request")
		return signedStatus(dir, t, key, st, now, stdout, 0)
	case code == "device_inactive":
		return fail(exitSuspended, "the device or its customer is archived (%s). The enrollment stays pending; an administrator must reactivate it. No new identity is created", res.err.Message)
	case code == "registration_revoked":
		st.Status, st.EnrollmentToken, st.Failure = statusFailed, "", code
		_ = dir.save(st)
		return fail(exitRevoked, "%s", res.err.Message)
	default:
		st.Status, st.EnrollmentToken, st.Failure = statusFailed, "", fmt.Sprintf("HTTP %d %s", res.status, code)
		if err := dir.save(st); err != nil {
			return fail(exitLocal, "%v", err)
		}
		return fail(exitRefused, "enrollment refused: HTTP %d %s. Ask for a new link, run \"reset --confirm\", then enroll again (a new key is created)", res.status, describe(res))
	}
}

// acceptResult validates a success answer and its consistency with the
// saved identity. An invalid answer is never taken as a registration: it
// is neither saved nor printed, and the saved registration identity, status
// and key stay unchanged. A signed request has already saved its advanced
// counter (and any clock correction) before the answer arrives.
func acceptResult(st *clientState, body []byte) (*registrationResult, error) {
	r, err := parseResult(body, st.KeyThumbprint)
	if err == nil {
		err = checkIdentity(st, r)
	}
	if err != nil {
		return nil, fail(exitInvalid, "%v. The answer is not accepted as a registration and was not saved; the saved registration identity, status (%s) and key are unchanged (the request counter and clock correction may have advanced). Check that --server is the TAM edge URL and report this to an administrator", err, st.Status)
	}
	return r, nil
}

func markEnrolled(dir *stateDir, st *clientState, r *registrationResult) error {
	st.Status = statusEnrolled
	st.EnrollmentToken = ""
	st.Failure = ""
	st.RegistrationID = *r.Registration.ID
	st.DeviceID = *r.Device.ID
	st.CustomerID = *r.Customer.ID
	if err := dir.save(st); err != nil {
		return fail(exitLocal, "the server registered this client but the state could not be saved: %v. Run status later to recover", err)
	}
	return nil
}

func status(o options, now func() time.Time, stdout io.Writer) error {
	t, err := newTransport(o.server, o.caFile, o.insecureHTTP, now)
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	dir, err := openStateDir(o.stateDir)
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	defer dir.Close()
	key, st, err := dir.load(o.server)
	if errors.Is(err, errNoState) {
		return fail(exitLocal, "no client state in %s; enroll first", o.stateDir)
	}
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	if o.counterRewind > 0 {
		if o.counterRewind > st.Counter {
			st.Counter = 0
		} else {
			st.Counter -= o.counterRewind
		}
		fmt.Fprintf(os.Stderr, "fault injection: counter moved back to %d\n", st.Counter)
	}
	return signedStatus(dir, t, key, st, now, stdout, 0)
}

// signedStatus sends GET /registration with a fresh proof. The counter is
// incremented and saved before the request is signed.
func signedStatus(dir *stateDir, t *transport, key ed25519.PrivateKey, st *clientState, now func() time.Time, stdout io.Writer, clockRetries int) error {
	st.Counter++
	if err := dir.save(st); err != nil {
		return fail(exitLocal, "cannot persist the request counter: %v", err)
	}
	jti, err := newUUIDv4()
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	proof, err := signJSON(key,
		requestHeader{Alg: "EdDSA", Typ: typRequest, Ver: protocolVersion, Kid: st.KeyThumbprint},
		requestPayload{
			Aud: st.Audience, Htm: http.MethodGet, Htu: st.Audience + "/registration", Bsh: bodyHash(nil),
			Iat: now().Unix() + st.ClockOffsetSeconds, Jti: jti, Ctr: st.Counter, Mfp: currentFingerprint(st),
		})
	if err != nil {
		return fail(exitLocal, "%v", err)
	}

	res, err := t.do(http.MethodGet, "/registration", nil, http.Header{"Authorization": {"TAM-Edge " + proof}})
	if err != nil {
		return fail(exitIncomplete, "%v", err)
	}

	switch {
	case res.status == http.StatusOK:
		r, err := acceptResult(st, res.body)
		if err != nil {
			return err
		}
		if st.Status == statusPending || st.Status == statusFailed {
			if err := markEnrolled(dir, st, r); err != nil {
				return err
			}
		}
		return printJSON(stdout, r)
	case res.err == nil:
		return fail(exitIncomplete, "unexpected HTTP %d", res.status)
	case res.err.Error == "clock_skew" && clockRetries == 0:
		serverTime, perr := parseProtocolTime(res.err.ServerTime)
		if perr != nil {
			return fail(exitIncomplete, "clock_skew without a valid server_time")
		}
		// Offset relative to the same clock that signs the proofs.
		st.ClockOffsetSeconds = serverTime.Unix() - now().Unix()
		fmt.Fprintf(os.Stderr, "warning: local clock differs from the server by %d s; using the server offset (fix the clock with NTP)\n", st.ClockOffsetSeconds)
		return signedStatus(dir, t, key, st, now, stdout, 1)
	case res.err.Error == "registration_revoked":
		st.Status, st.EnrollmentToken = statusRevoked, ""
		if st.RegistrationID == "" {
			st.Status, st.Failure = statusFailed, "registration_revoked"
		}
		_ = dir.save(st)
		return fail(exitRevoked, "%s", res.err.Message)
	case res.err.Error == "device_inactive":
		return fail(exitSuspended, "%s", res.err.Message)
	case res.err.Error == "unknown_key" && st.Status == statusPending:
		st.Status, st.EnrollmentToken, st.Failure = statusFailed, "", "unknown_key"
		_ = dir.save(st)
		return fail(exitRefused, "the server answered unknown_key: it holds no registration for this key now. This alone does not prove that the enrollment was never committed (for example after a server restore, or while an earlier request is still being processed). The client does not enroll again by itself. Ask an administrator to check the device's edge registration in the Console and revoke anything left from this attempt, issue a new link, then run \"reset --confirm\" and enroll again")
	default:
		return fail(exitRefused, "HTTP %d %s", res.status, describe(res))
	}
}

func reset(o options, stdout io.Writer) error {
	if !o.confirm {
		return fail(exitLocal, "reset deletes this client's private key and state; repeat with --confirm")
	}
	dir, err := openStateDir(o.stateDir)
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	defer dir.Close()
	removed, err := dir.reset()
	if err != nil {
		return fail(exitLocal, "%v", err)
	}
	return printJSON(stdout, map[string]any{"removed": removed})
}

func currentFingerprint(st *clientState) string {
	id, err := os.ReadFile(machineIDFile)
	if err != nil {
		return ""
	}
	return machineFingerprint(id, st.KeyThumbprint)
}

// machineIDFile is set from --machine-id-file.
var machineIDFile = "/etc/machine-id"

func backoff(attempt int) time.Duration {
	ceiling := 2 * time.Second << min(attempt, 5)
	if ceiling > 60*time.Second {
		ceiling = 60 * time.Second
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(ceiling)))
	if err != nil {
		return ceiling
	}
	return time.Duration(n.Int64()) + 100*time.Millisecond
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func printJSON(w io.Writer, v any) error {
	data, err := marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}
