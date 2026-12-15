//go:build linux

package client

// Classification of one monitoring-report exchange (F12-S4F5). Pure:
// nothing here sends, reserves, dequeues, retries, reads files or changes an
// outbox. Its caller is the guarded report send cycle (F12-S4H2B), which the
// supervisor tick runs since F12-S4H2D2.

// reportResponseKind is the outbox operation one report answer allows. The
// zero value is invalid.
type reportResponseKind int

const (
	reportResponseACK     reportResponseKind = iota + 1 // a valid acknowledgement of the sent report, for ApplyACK
	reportResponseRefusal                               // a strict HTTP 409 refusal with a modeled code, for ApplyRefusal
)

// reportResponseOutcome is the result for the request that carried Sent.
// ACK is set for reportResponseACK only and is owned by the caller; Code
// is set for reportResponseRefusal only.
type reportResponseOutcome struct {
	Kind reportResponseKind
	Sent reportSentHead
	ACK  []byte
	Code string
}

// reportRefusalCodes are the 409 codes the outbox models (ApplyRefusal):
// capacity, the two intervention codes and (F12-S4H2A) the three binding
// codes of the retry ledger.
var reportRefusalCodes = []string{reportRefusalCapacityExhausted, reportInterventionConflict, reportInterventionSeqConflict,
	reportRetryUnknownConfig, reportRetryConfigDigestMismatch, reportRetryUnknownItem}

// reportOutcomeFromManagement classifies r, the result of the one
// monitoring-report exchange that sent the report identified by sent.
//
// Caller contract: r and sent come from the same invocation; sent was copied
// with reportSentHeadOf when the request was built and is never looked up
// when the answer arrives. Nothing here can tell where r came from: a valid
// result and context are not proof that they belong together or that the
// answer is authentic.
//
// An error means the arguments are invalid or inconsistent (an invalid
// context, or a result that no exchange produces): a caller fault, no
// outcome. ok false with a nil error means a valid result that allows no
// outbox change: any status other than 200 and 409, a 200 whose body is not
// a strict acknowledgement of exactly the sent report_id and report_seq
// (malformed, oversized, foreign), a 409 that is not strict or whose code is
// not modeled, a modeled code under any other status, a transport failure or
// cancellation, a body fault, a local fault and a block saved by this
// exchange. The binding codes unknown_config, config_digest_mismatch and
// unknown_item (F12-S4H2A) are modeled only as a strict HTTP 409 refusal. ok true gives either the
// acknowledgement bytes or the refusal code, each with sent unchanged. It
// never builds an acknowledgement and decides no retry or recovery.
func reportOutcomeFromManagement(r managementResponse, sent reportSentHead) (reportResponseOutcome, bool, error) {
	if err := sent.check(); err != nil {
		return reportResponseOutcome{}, false, err
	}
	if err := checkManagementResponse(r); err != nil {
		return reportResponseOutcome{}, false, err
	}
	switch {
	case r.Outcome == managementLocal, r.BlockedCode != "":
		return reportResponseOutcome{}, false, nil
	case r.Outcome == managementAnswered:
		// The bound is checked before any parse.
		if len(r.Body) > monitoringACKMax {
			return reportResponseOutcome{}, false, nil
		}
		if _, err := parseMonitoringACK(r.Body, sent.ReportID, sent.ReportSeq); err != nil {
			return reportResponseOutcome{}, false, nil
		}
		return reportResponseOutcome{Kind: reportResponseACK, Sent: sent, ACK: append([]byte{}, r.Body...)}, true, nil
	case r.Outcome == managementRefused && r.Status == 409 && r.Refusal.Strict && hmContains(reportRefusalCodes, r.Refusal.Code):
		return reportResponseOutcome{Kind: reportResponseRefusal, Sent: sent, Code: r.Refusal.Code}, true, nil
	}
	return reportResponseOutcome{}, false, nil
}
