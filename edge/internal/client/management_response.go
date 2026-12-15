package client

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Structured result of one signed management exchange (F12-S4E2E). The
// broker's exchange core fills it; signed() keeps returning exactly what it
// always returned. Nothing in production maps it to monitoring yet.

// managementOutcome classifies one exchange. The zero value is invalid.
type managementOutcome int

const (
	managementAnswered  managementOutcome = iota + 1 // status 200, body fully read and within the bound
	managementRefused                                // any other status, body fully read and within the bound
	managementTransport                              // a request was handed to the HTTP client and no answer came back
	managementBodyFault                              // an answer whose body failed to read or exceeded the bound
	managementLocal                                  // a local fault; Stage names it
)

// managementStage names the local fault of a managementLocal outcome.
type managementStage int

const (
	managementStageBlocked          managementStage = iota + 1 // persistent block already set; nothing sent
	managementStageCounterExhausted                            // counter at its maximum; nothing sent
	managementStageCounterSave                                 // saving the incremented counter failed; nothing sent
	managementStageJTI                                         // generating the request jti failed
	managementStageSign                                        // signing the proof failed
	managementStageRequest                                     // building the HTTP request failed
	managementStageOffsetSave                                  // saving the learned clock offset failed (after a 401 clock_skew answer)
	managementStageBlockSave                                   // saving the persistent block failed (after a blocking answer)
	managementStageRetryExhausted                              // the unreachable end of the retry loop; never a valid result
)

// managementResponseMax is the largest response body the broker accepts.
const managementResponseMax = 65536

// managementBlockCodes are the refusal codes that set the persistent broker
// block in signed(), independent of the status (legacy behavior).
var managementBlockCodes = []string{"registration_revoked", "registration_conflicted", "replayed_request", "counter_replayed", "unknown_key"}

// managementRefusal is the refusal read from one non-200 body.
//
// The legacy fields reproduce exactly what signed() has always derived: a
// best-effort decode whose error is ignored, so a member filled before a
// later type error or before trailing data still counts. The broker's
// clock retry and block decisions use only the legacy fields.
//
// The strict fields are set only when Strict is true. Strict means the body
// is one well-formed JSON object whose known members have their exact
// lowercase names and types; it says nothing about who produced the body
// (responses are not signed; authority comes from HTTPS to the configured
// audience and the exact status and code the Center emits).
type managementRefusal struct {
	LegacyCode       string
	LegacyServerTime string

	Strict     bool
	Code       string // the "error" member; "" when the object has none
	HasMessage bool   // the object has a string "message" member
	ServerTime string // the "server_time" member, unparsed
}

var managementCode = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)

// managementRefusalDepth bounds the nesting of a strict refusal body. The
// Center's deepest refusal member (supported) has depth 2.
const managementRefusalDepth = 8

// managementKnownMembers are the refusal members the edge knows (errorBody).
var managementKnownMembers = []string{"error", "message", "hint", "server_time", "supported", "retry_after"}

// parseManagementRefusal reads a refusal body. It never fails: a body that
// is not a strict refusal leaves Strict false and only the legacy fields
// set (possibly empty). A body over managementResponseMax is not parsed at
// all; exchange() never passes one (it is a body fault there).
func parseManagementRefusal(body []byte) managementRefusal {
	if len(body) > managementResponseMax {
		return managementRefusal{}
	}
	var legacy errorBody
	_ = strictTelemetryDecode(body, &legacy)
	r := managementRefusal{LegacyCode: legacy.Error, LegacyServerTime: legacy.ServerTime}
	strict, ok := strictManagementRefusal(body)
	if ok {
		strict.LegacyCode, strict.LegacyServerTime = r.LegacyCode, r.LegacyServerTime
		return strict
	}
	return r
}

func strictManagementRefusal(body []byte) (managementRefusal, bool) {
	var r managementRefusal
	top, ok := mwDecode(body, managementRefusalDepth)
	if !ok {
		return r, false
	}
	for name, value := range top {
		if !hmContains(managementKnownMembers, name) {
			// encoding/json matches member names case-insensitively, so a
			// case variant of a known member would act as that member.
			for _, known := range managementKnownMembers {
				if strings.EqualFold(name, known) {
					return r, false
				}
			}
			continue
		}
		switch name {
		case "error":
			if r.Code, ok = mwString(value, managementCode); !ok {
				return r, false
			}
		case "message":
			if _, ok = value.(string); !ok {
				return r, false
			}
			r.HasMessage = true
		case "hint":
			if _, ok = value.(string); !ok {
				return r, false
			}
		case "server_time":
			if r.ServerTime, ok = value.(string); !ok {
				return r, false
			}
		case "supported":
			list, ok := value.([]any)
			if !ok {
				return r, false
			}
			for _, v := range list {
				if _, ok := hmIntValue(v); !ok {
					return r, false
				}
			}
		case "retry_after":
			if n, ok := hmIntValue(value); !ok || n < 0 {
				return r, false
			}
		}
	}
	r.Strict = true
	return r, true
}

// managementResponse is the structured result of one exchange.
//
// Attempts counts the requests handed to the HTTP client (0, 1 or 2).
// ClockRetried means a 401 clock_skew answer taught an offset, the offset
// was saved and a second attempt was started; if that attempt then fails
// before sending, the result is that local fault (Attempts 1, JTI "",
// Status 0, no refusal), exactly as signed() reports it. BlockedCode is set
// only after the persistent block was saved by this call.
type managementResponse struct {
	Outcome      managementOutcome
	Stage        managementStage   // managementLocal only
	Status       int               // the answer's status (Answered, Refused, BodyFault, offset/block save faults); else 0
	JTI          string            // exactly the jti signed() returns
	Body         []byte            // Answered only; owned by the caller
	Refusal      managementRefusal // Refused, offset/block save faults
	Attempts     int
	ClockRetried bool
	Canceled     bool   // Transport only: the context was done when the transport failed
	BlockedCode  string // Refused only
}

// monitoringFetchFromManagement maps one exchange result of a
// monitoring-config request to a reducer input. It is pure; its caller is
// the supervisor monitoring tick (F12-S4H2D2).
//
// ok false with a nil error means no reducer input by design: a local fault
// (including an existing block) or a block persisted by this call, both of
// which the broker block covers. An error means the arguments are invalid
// or inconsistent, which is a caller fault; no reducer input either.
//
// Only a 200 answer becomes an answer, bound to the request jti. A 403
// device_inactive refusal needs a strict body; a 404 is not_provided only
// for a strict object without an error member and with a string message
// (the framework shape for an unknown route). Everything else, including
// a 404 with any error member, a malformed or non-JSON 404 and a body
// fault, is transient.
func monitoringFetchFromManagement(r managementResponse, deviceID, registrationID string) (monitoringFetchOutcome, bool, error) {
	if !uuidAny.MatchString(deviceID) || !uuidAny.MatchString(registrationID) {
		return monitoringFetchOutcome{}, false, errors.New("management mapping: enrolled identity")
	}
	if err := checkManagementResponse(r); err != nil {
		return monitoringFetchOutcome{}, false, err
	}
	switch {
	case r.Outcome == managementLocal, r.BlockedCode != "":
		return monitoringFetchOutcome{}, false, nil
	case r.Outcome == managementAnswered:
		return monitoringFetchOutcome{Kind: monitoringFetchAnswer, Body: append([]byte{}, r.Body...), Binding: monitoringBinding{RequestJTI: r.JTI, DeviceID: deviceID, RegistrationID: registrationID}}, true, nil
	case r.Outcome == managementRefused && r.Status == 403 && r.Refusal.Strict && r.Refusal.Code == monitoringRefusalInactive:
		return monitoringFetchOutcome{Kind: monitoringFetchRefused, Code: monitoringRefusalInactive}, true, nil
	case r.Outcome == managementRefused && r.Status == 404 && r.Refusal.Strict && r.Refusal.Code == "" && r.Refusal.HasMessage:
		return monitoringFetchOutcome{Kind: monitoringFetchRefused, Code: monitoringRefusalNotProvided}, true, nil
	}
	return monitoringFetchOutcome{Kind: monitoringFetchTransient}, true, nil
}

// checkManagementResponse refuses a result that no exchange produces, so a
// hand-built value cannot bypass the status and outcome rules.
//
// Each outcome and local stage has one shape. An exchange sends at most one
// request per loop pass and starts a second pass only after a saved clock
// offset, so Attempts is 1 for the pass that sent (0 for a fault before
// sending) plus 1 when ClockRetried. A refusal is read only from a sent
// request's answer: Refused, and the offset and block save faults. A strict
// refusal always agrees with the legacy decode of the same body. Not
// checked, because it depends on the wall clock at exchange time: whether a
// first-pass 401 clock_skew refusal had a server_time within the retry
// window. managementStageRetryExhausted is unreachable and refused.
func checkManagementResponse(r managementResponse) error {
	fail := func(what string) error { return fmt.Errorf("management mapping: inconsistent %s", what) }
	if r.Outcome < managementAnswered || r.Outcome > managementLocal {
		return fail("outcome")
	}
	if (r.Outcome == managementLocal) != (r.Stage != 0) || r.Stage < 0 || r.Stage >= managementStageRetryExhausted {
		return fail("stage")
	}
	if r.Body != nil && r.Outcome != managementAnswered {
		return fail("body")
	}
	if r.Canceled && r.Outcome != managementTransport {
		return fail("canceled")
	}
	f := r.Refusal
	if f.Strict {
		if f.Code != f.LegacyCode || f.ServerTime != f.LegacyServerTime || (f.Code != "" && !managementCode.MatchString(f.Code)) {
			return fail("strict refusal")
		}
	} else if f.Code != "" || f.HasMessage || f.ServerTime != "" {
		return fail("refusal")
	}
	retried := 0
	if r.ClockRetried {
		retried = 1
	}
	sent := r.Outcome != managementLocal || r.Stage == managementStageOffsetSave || r.Stage == managementStageBlockSave
	if !sent {
		// Nothing was sent in the last pass: no jti, status or refusal.
		if r.Attempts != retried || r.JTI != "" || r.Status != 0 || f != (managementRefusal{}) || r.BlockedCode != "" {
			return fail("local fault before sending")
		}
		return nil
	}
	if r.Attempts != retried+1 || !uuidV4.MatchString(r.JTI) {
		return fail("attempts or request jti")
	}
	answered := r.Status >= 100 && r.Status <= 599
	refusal := answered && r.Status != 200
	blockCode := hmContains(managementBlockCodes, f.LegacyCode)
	switch {
	case r.Outcome == managementAnswered:
		if r.Status != 200 || f != (managementRefusal{}) || r.BlockedCode != "" {
			return fail("answer")
		}
	case r.Outcome == managementTransport:
		if r.Status != 0 || f != (managementRefusal{}) || r.BlockedCode != "" {
			return fail("transport")
		}
	case r.Outcome == managementBodyFault:
		if !answered || f != (managementRefusal{}) || r.BlockedCode != "" {
			return fail("body fault")
		}
	case r.Outcome == managementRefused:
		// A legacy block code always sets the block; reaching Refused
		// means it was saved.
		if !refusal || (blockCode && r.BlockedCode != f.LegacyCode) || (!blockCode && r.BlockedCode != "") {
			return fail("refusal or block")
		}
	case r.Stage == managementStageOffsetSave:
		if _, e := time.Parse(time.RFC3339Nano, f.LegacyServerTime); r.Status != 401 || f.LegacyCode != "clock_skew" || e != nil || r.ClockRetried || r.BlockedCode != "" {
			return fail("offset save")
		}
	case r.Stage == managementStageBlockSave:
		if !refusal || !blockCode || r.BlockedCode != "" {
			return fail("block save")
		}
	}
	return nil
}
