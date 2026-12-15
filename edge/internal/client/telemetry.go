package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Telemetry API version 1 as seen by the edge (F10 contract §3.1–§3.7):
// signed batches to {telemetry url}/batches and the classification of
// every answer. Records are deleted only on a final per-record status of a
// fully validated HTTP 200; no request-level answer deletes anything.

const typTelemetry = "tam-telemetry+jwt"

// telemetryPayload: member order is the wire order of the shared vectors.
type telemetryPayload struct {
	Aud string `json:"aud"`
	Htm string `json:"htm"`
	Htu string `json:"htu"`
	Bsh string `json:"bsh"`
	Iat int64  `json:"iat"`
	Jti string `json:"jti"`
	Mfp string `json:"mfp,omitempty"`
}

// telemetryProof signs one batch body. No counter: replay safety comes from
// iat and per-record idempotency (contract §3.2).
func telemetryProof(key ed25519.PrivateKey, kid, audience string, body []byte, iat int64, jti, mfp string) (string, error) {
	return signJSON(key,
		requestHeader{Alg: "EdDSA", Typ: typTelemetry, Ver: protocolVersion, Kid: kid},
		telemetryPayload{Aud: audience, Htm: http.MethodPost, Htu: audience + "/batches", Bsh: bodyHash(body), Iat: iat, Jti: jti, Mfp: mfp})
}

// Final per-record statuses and the codes each may carry.
var (
	quarantineCodes = map[string]bool{"invalid_record": true, "future_time": true, "id_reuse": true}
	rejectCodes     = map[string]bool{"unsupported_type": true, "unsupported_schema": true, "too_old": true, "quarantine_full": true}
	serverTimeMs    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
)

type recordResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
}

type batchResponse struct {
	serverMs           int64
	registrationStatus string
	results            []recordResult
}

// parseBatchResponse validates a 200 body against the request: strict
// JSON, format 1, same batch id, server time with milliseconds, one result
// per request record in the same order, known statuses and codes. Unknown
// extra members are ignored.
func parseBatchResponse(data []byte, batchID string, ids []string) (*batchResponse, error) {
	var r struct {
		Format             *int64            `json:"format"`
		BatchID            *string           `json:"batch_id"`
		ServerTime         *string           `json:"server_time"`
		RegistrationStatus *string           `json:"registration_status"`
		Results            *[]map[string]any `json:"results"`
	}
	if err := strictTelemetryDecode(data, &r); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	switch {
	case r.Format == nil || *r.Format != 1:
		return nil, errors.New("format is not 1")
	case r.BatchID == nil || *r.BatchID != batchID:
		return nil, errors.New("batch_id differs from the request")
	case r.ServerTime == nil || !serverTimeMs.MatchString(*r.ServerTime):
		return nil, errors.New("server_time missing or not YYYY-MM-DDTHH:MM:SS.sssZ")
	case r.RegistrationStatus == nil || (*r.RegistrationStatus != "active" && *r.RegistrationStatus != "conflicted"):
		return nil, errors.New("registration_status is not active or conflicted")
	case r.Results == nil || len(*r.Results) != len(ids):
		return nil, errors.New("results do not match the request records")
	}
	server, err := time.Parse(time.RFC3339Nano, *r.ServerTime)
	if err != nil {
		return nil, fmt.Errorf("server_time: %w", err)
	}
	out := &batchResponse{serverMs: server.UnixMilli(), registrationStatus: *r.RegistrationStatus}
	for i, raw := range *r.Results {
		id, _ := raw["id"].(string)
		status, _ := raw["status"].(string)
		code, hasCode := raw["code"]
		codeText, codeIsText := code.(string)
		if id != ids[i] {
			return nil, fmt.Errorf("result %d is for %q, not %q", i, id, ids[i])
		}
		switch status {
		case "accepted", "duplicate":
			if hasCode {
				return nil, fmt.Errorf("result %d: %s with a code", i, status)
			}
		case "quarantined":
			if !codeIsText || !quarantineCodes[codeText] {
				return nil, fmt.Errorf("result %d: quarantined with code %v", i, code)
			}
		case "rejected":
			if !codeIsText || !rejectCodes[codeText] {
				return nil, fmt.Errorf("result %d: rejected with code %v", i, code)
			}
		default:
			return nil, fmt.Errorf("result %d: unknown status %q", i, status)
		}
		out.results = append(out.results, recordResult{ID: id, Status: status, Code: codeText})
	}
	return out, nil
}

// Request-level answer classes (contract §3.7, C6; design §5.3).
type answerClass int

const (
	classFinal     answerClass = iota // valid 200, per-record results
	classUnknown                      // the batch may have been stored
	classNotStored                    // definitive: nothing stored by this request
	classClockSkew                    // learn the offset, resend once
	classRevoked                      // stop, exit 4
	classInactive                     // pause, retry every 5 minutes
	classTooLarge                     // split the batch
	classRefused                      // client or configuration problem, exit 5
)

func (c answerClass) String() string {
	return [...]string{"final", "outcome unknown", "not stored by this request", "clock skew", "revoked", "inactive", "too large", "refused"}[c]
}

type answer struct {
	class      answerClass
	status     int
	code       string
	detail     string
	retryAfter time.Duration
	serverMs   int64 // clock_skew server time
	response   *batchResponse
}

type telemetryError struct {
	Error *struct {
		Code       *string `json:"code"`
		Message    string  `json:"message"`
		ServerTime string  `json:"server_time"`
	} `json:"error"`
}

// classify maps one HTTP exchange to its class. transportErr covers
// connection failures, timeouts, resets and truncated bodies.
func classify(status int, header http.Header, body []byte, transportErr error, batchID string, ids []string) answer {
	if transportErr != nil {
		if errors.Is(transportErr, errRedirect) {
			return answer{class: classRefused, detail: transportErr.Error()}
		}
		return answer{class: classUnknown, detail: transportErr.Error()}
	}
	a := answer{status: status, retryAfter: parseRetryAfter(header)}
	if status == http.StatusOK {
		r, err := parseBatchResponse(body, batchID, ids)
		if err != nil {
			a.class, a.detail = classUnknown, "invalid 200 answer: "+err.Error()
			return a
		}
		a.class, a.response = classFinal, r
		return a
	}
	var e telemetryError
	isJSON := strictTelemetryDecode(body, &e) == nil && e.Error != nil && e.Error.Code != nil && *e.Error.Code != ""
	if isJSON {
		a.code = *e.Error.Code
		a.detail = e.Error.Message
	} else {
		a.detail = "non-JSON answer"
	}
	switch {
	case status < 400:
		a.class = classUnknown
	case status == http.StatusRequestEntityTooLarge:
		a.class = classTooLarge
	case status == http.StatusTooManyRequests:
		a.class = map[bool]answerClass{true: classNotStored, false: classUnknown}[isJSON]
	case status >= 500:
		if isJSON && status == http.StatusServiceUnavailable && (a.code == "backpressure" || a.code == "authority_unavailable") {
			a.class = classNotStored
		} else {
			a.class = classUnknown // intake_unavailable, non-JSON, 502/504, anything else
		}
	case !isJSON:
		a.class = classRefused
	case status == http.StatusUnauthorized && a.code == "clock_skew":
		t, err := time.Parse(time.RFC3339Nano, e.Error.ServerTime)
		if err != nil || !recordTimePattern.MatchString(e.Error.ServerTime) {
			a.class, a.detail = classRefused, "clock_skew without a valid server_time"
			return a
		}
		a.class, a.serverMs = classClockSkew, t.UnixMilli()
	case status == http.StatusUnauthorized && (a.code == "unknown_key" || a.code == "replayed_request"):
		a.class = classNotStored
	case status == http.StatusForbidden && a.code == "registration_revoked":
		a.class = classRevoked
	case status == http.StatusForbidden && a.code == "device_inactive":
		a.class = classInactive
	default:
		a.class = classRefused
	}
	return a
}

func strictTelemetryDecode(data []byte, target any) error {
	if err := validJSONUnicode(data); err != nil {
		return err
	}
	return strictDecode(data, target)
}

func parseRetryAfter(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || n < 0 {
		return 0
	}
	// Clamp before converting seconds to nanoseconds to avoid integer overflow.
	if n >= int(backoffMax/time.Second) {
		return backoffMax
	}
	return time.Duration(n) * time.Second
}

// Backoff of the heartbeat sender: attempt n waits uniformly in
// [max(2 s, c/2), c] with c = min(60 s, 2 s·2^n); Retry-After raises it up
// to at most 60 s.
const (
	backoffMin = 2 * time.Second
	backoffMax = 60 * time.Second
)

func telemetryBackoff(attempt int, retryAfter time.Duration, random func(n int64) int64) time.Duration {
	ceiling := backoffMax
	if attempt < 5 {
		ceiling = backoffMin << attempt
	}
	floor := max(backoffMin, ceiling/2)
	wait := floor
	if span := int64(ceiling - floor); span > 0 {
		wait += time.Duration(random(span + 1))
	}
	if retryAfter > wait {
		wait = min(retryAfter, backoffMax)
	}
	return wait
}

func cryptoRandom(n int64) int64 {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return n / 2
	}
	return v.Int64()
}

// readBody reads a response body; a body cut short by the server (or
// longer than the limit) is an error, never a partial answer.
func readBody(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("answer larger than 1 MiB")
	}
	return data, nil
}
