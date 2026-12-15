package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Durable heartbeat spool (F10 contract §9, C2g), STATE/spool/:
//
//	NNNNNNNNNNNNNNNN-<id>.json   one record, RFC 8785 canonical bytes, immutable
//	meta.json                    sequences, drop counters, drops in progress
//
// A record is written (temp, fsync, rename, directory fsync) before it is
// first sent and is never rewritten; it is deleted only after a final
// per-record status in a valid HTTP 200, or dropped by the limits with a
// persistent counter. The state directory lock covers the spool.
//
// The same format holds the separate host metrics queue (STATE/metrics-spool/,
// owner decision D2; see metrics_queue.go): its own limits, counters and
// registration binding, and a meta.json with "kind":"host_metrics". A
// heartbeat meta.json never has a kind member, so its bytes are unchanged.

const (
	spoolDirName  = "spool"
	spoolMetaFile = "meta.json"
)

// spoolKind is what one spool directory holds.
type spoolKind struct {
	dir      string // directory name under the state directory
	metaKind string // meta.json "kind"; "" for the heartbeat spool (member absent)
	limits   spoolLimits
	// record checks the envelope of a stored record beyond the common checks
	// (nil: none); body is the raw body member.
	record func(typ string, schema json.Number, body json.RawMessage) error
}

var heartbeatSpoolKind = spoolKind{dir: spoolDirName, limits: defaultSpoolLimits}

type spoolLimits struct {
	records int
	bytes   int64
	maxAge  time.Duration
}

// defaultSpoolLimits: 7 days of heartbeats at 60 s, 64 MiB, 7 days.
var defaultSpoolLimits = spoolLimits{records: 10080, bytes: 64 << 20, maxAge: 7 * 24 * time.Hour}

var recordFileName = regexp.MustCompile(`^([0-9]{16})-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.json$`)

type spoolMeta struct {
	Version         int      `json:"version"`
	Kind            string   `json:"kind,omitempty"`
	RegistrationID  string   `json:"registration_id"`
	KeyThumbprint   string   `json:"key_thumbprint"`
	NextSequence    uint64   `json:"next_sequence"`
	HeartbeatSeq    uint64   `json:"heartbeat_seq"`
	DroppedOverflow uint64   `json:"dropped_overflow_total"`
	DroppedRejected uint64   `json:"dropped_rejected_total"`
	DroppedExpired  uint64   `json:"dropped_expired_total"`
	DropPending     []string `json:"drop_pending"`
}

type spoolEntry struct {
	seq        uint64
	id         string
	name       string
	occurredAt string
	occurredMs int64
	size       int64
}

type spool struct {
	kind    spoolKind
	path    string
	meta    spoolMeta
	entries []spoolEntry // ascending local sequence
	bytes   int64
	limits  spoolLimits
	cleaned int // temporary files removed when opened
}

// spoolStats is the "spool" member of a heartbeat body.
type spoolStats struct {
	PendingRecords  uint64  `json:"pending_records"`
	PendingBytes    uint64  `json:"pending_bytes"`
	DroppedOverflow uint64  `json:"dropped_overflow_total"`
	DroppedRejected uint64  `json:"dropped_rejected_total"`
	DroppedExpired  uint64  `json:"dropped_expired_total"`
	OldestOccurred  *string `json:"oldest_occurred_at"`
}

// openSpool opens (create: and creates) the spool of an enrolled identity.
// Leftover temporary files from an interrupted write are removed and never
// read as records; any other unexpected or invalid file is an error.
func openSpool(stateDir string, st *clientState, create bool) (*spool, error) {
	return openSpoolOf(stateDir, st, create, heartbeatSpoolKind)
}

// openSpoolOf opens the spool of kind k (see openSpool).
func openSpoolOf(stateDir string, st *clientState, create bool, k spoolKind) (*spool, error) {
	path := filepath.Join(stateDir, k.dir)
	s := &spool{kind: k, path: path, limits: k.limits}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if !create {
			s.meta = s.newMeta(st)
			return s, nil
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			return nil, err
		}
		if err := syncDir(stateDir); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := checkPrivate(path, true); err != nil {
		return nil, err
	}

	names, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	// Everything is validated read-only first (files, meta.json, binding,
	// sequences); leftovers are removed and interrupted drops finished only
	// for a spool that is then known to be this client's.
	haveMeta := false
	var leftovers []string
	for _, e := range names {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, ".tmp-"):
			if !e.Type().IsRegular() {
				return nil, fmt.Errorf("unexpected file %s in %s; refusing to use the spool", name, path)
			}
			leftovers = append(leftovers, name)
		case name == spoolMetaFile:
			haveMeta = true
		case recordFileName.MatchString(name):
			entry, err := loadRecordFile(path, name, k.record)
			if err != nil {
				return nil, fmt.Errorf("spool record %s is invalid (%v). Records are written atomically, so this file was changed outside the client; the client does not delete it by itself. Inspect %s, then remove the file or run \"reset --confirm\"", name, err, path)
			}
			s.entries = append(s.entries, entry)
			s.bytes += entry.size
		default:
			return nil, fmt.Errorf("unexpected file %s in %s; refusing to use the spool", name, path)
		}
	}
	sort.Slice(s.entries, func(i, j int) bool { return s.entries[i].seq < s.entries[j].seq })

	switch {
	case haveMeta:
		if err := checkPrivate(filepath.Join(path, spoolMetaFile), false); err != nil {
			return nil, err
		}
		m, err := readSpoolMeta(filepath.Join(path, spoolMetaFile), k.metaKind)
		if err != nil {
			return nil, fmt.Errorf("corrupt %s/%s: %w", k.dir, spoolMetaFile, err)
		}
		s.meta = *m
	case len(s.entries) > 0:
		return nil, fmt.Errorf("the spool in %s has records but no %s; refusing to guess its counters", path, spoolMetaFile)
	default:
		s.meta = s.newMeta(st)
	}
	if s.meta.RegistrationID != st.RegistrationID || s.meta.KeyThumbprint != st.KeyThumbprint {
		return nil, fmt.Errorf("the spool in %s belongs to registration %s, not to this client's registration %s; its records must not be sent with another identity", path, s.meta.RegistrationID, st.RegistrationID)
	}
	if n := len(s.entries); n > 0 && s.entries[n-1].seq >= s.meta.NextSequence {
		return nil, fmt.Errorf("inconsistent spool: record sequence %d is not below next_sequence %d", s.entries[n-1].seq, s.meta.NextSequence)
	}
	for _, name := range leftovers {
		if err := os.Remove(filepath.Join(path, name)); err != nil {
			return nil, err
		}
		s.cleaned++
	}
	if s.cleaned > 0 {
		if err := syncDir(path); err != nil {
			return nil, err
		}
	}
	// Complete drops interrupted by a crash; their counters are already saved.
	if len(s.meta.DropPending) > 0 {
		if err := s.finishDrops(s.meta.DropPending); err != nil {
			return nil, err
		}
	} else if !haveMeta && create {
		if err := s.saveMeta(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func newSpoolMeta(st *clientState) spoolMeta {
	return spoolMeta{Version: 1, RegistrationID: st.RegistrationID, KeyThumbprint: st.KeyThumbprint}
}

func (s *spool) newMeta(st *clientState) spoolMeta {
	m := newSpoolMeta(st)
	m.Kind = s.kind.metaKind
	return m
}

// readSpoolMeta reads meta.json of a spool whose kind is kind ("" for the
// heartbeat spool, whose meta.json has no kind member). Only the heartbeat
// spool counts heartbeat sequences.
func readSpoolMeta(path, kind string) (*spoolMeta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeSpoolMeta(data, kind)
}

// decodeSpoolMeta applies the readSpoolMeta rules to bytes already read, for
// readers that hold a verified directory handle instead of a path.
func decodeSpoolMeta(data []byte, kind string) (*spoolMeta, error) {
	if err := checkDuplicateKeys(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m spoolMeta
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("unexpected data after the object")
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("unsupported spool version %d", m.Version)
	}
	// The kind member is exact: absent in a heartbeat meta.json (as before
	// F12-S4I1, even empty or null is refused), present with exactly the
	// queue's kind otherwise. encoding/json matches member names case-
	// insensitively ("Kind", "KIND", the Kelvin sign), so any other spelling
	// of the name is refused: it would decode into Kind unseen by this check.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, err
	}
	for name := range members {
		if name != "kind" && strings.EqualFold(name, "kind") {
			return nil, fmt.Errorf("spool kind member spelled %q", name)
		}
	}
	raw, has := members["kind"]
	switch {
	case kind == "" && has:
		return nil, fmt.Errorf("spool kind %s in the heartbeat spool", raw)
	case kind != "" && !has:
		return nil, fmt.Errorf("spool kind missing, not %q", kind)
	case kind != "" && string(raw) != strconv.Quote(kind):
		return nil, fmt.Errorf("spool kind %s, not %q", raw, kind)
	}
	if kind != "" && m.HeartbeatSeq != 0 {
		return nil, errors.New("heartbeat_seq in a spool without heartbeats")
	}
	if !uuidAny.MatchString(m.RegistrationID) {
		return nil, errors.New("registration_id invalid")
	}
	for _, name := range m.DropPending {
		if !recordFileName.MatchString(name) {
			return nil, fmt.Errorf("drop_pending entry %q is not a record file name", name)
		}
	}
	return &m, nil
}

func (s *spool) saveMeta() error {
	if s.meta.DropPending == nil {
		s.meta.DropPending = []string{}
	}
	data, err := json.MarshalIndent(s.meta, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(s.path, spoolMetaFile, append(data, '\n'))
}

// loadRecordFile validates one record file: private regular file, strict
// canonical JSON object whose id is the one in the file name, and the
// spool kind's own record check (nil: none).
func loadRecordFile(dir, name string, check func(string, json.Number, json.RawMessage) error) (spoolEntry, error) {
	m := recordFileName.FindStringSubmatch(name)
	full := filepath.Join(dir, name)
	if err := checkPrivate(full, false); err != nil {
		return spoolEntry{}, err
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return spoolEntry{}, err
	}
	canonical, err := canonicalJSON(data)
	if err != nil {
		return spoolEntry{}, err
	}
	if !bytes.Equal(canonical, data) {
		return spoolEntry{}, errors.New("not in canonical form")
	}
	var r struct {
		ID         *string          `json:"id"`
		Type       *string          `json:"type"`
		Schema     *json.Number     `json:"schema"`
		OccurredAt *string          `json:"occurred_at"`
		Body       *json.RawMessage `json:"body"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return spoolEntry{}, err
	}
	if r.ID == nil || r.Type == nil || r.Schema == nil || r.OccurredAt == nil || r.Body == nil {
		return spoolEntry{}, errors.New("record members missing")
	}
	if *r.ID != m[2] {
		return spoolEntry{}, errors.New("id differs from the file name")
	}
	if _, err := strconv.ParseInt(string(*r.Schema), 10, 64); err != nil {
		return spoolEntry{}, errors.New("schema is not an integer")
	}
	if check != nil {
		if err := check(*r.Type, *r.Schema, *r.Body); err != nil {
			return spoolEntry{}, err
		}
	}
	at, err := parseRecordTime(*r.OccurredAt)
	if err != nil {
		return spoolEntry{}, err
	}
	seq, _ := strconv.ParseUint(m[1], 10, 64)
	return spoolEntry{seq: seq, id: m[2], name: name, occurredAt: *r.OccurredAt, occurredMs: at.UnixMilli(), size: int64(len(data))}, nil
}

var recordTimePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$`)

// parseRecordTime accepts YYYY-MM-DDTHH:MM:SS(.d{1,3})?Z in [2000, 2100).
func parseRecordTime(s string) (time.Time, error) {
	if !recordTimePattern.MatchString(s) {
		return time.Time{}, fmt.Errorf("%q is not a record time", s)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 2000 || t.Year() > 2099 {
		return time.Time{}, fmt.Errorf("%q is not a record time in [2000, 2100)", s)
	}
	return t, nil
}

func formatRecordTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

func (s *spool) stats() spoolStats {
	st := spoolStats{
		PendingRecords:  uint64(len(s.entries)),
		PendingBytes:    uint64(s.bytes),
		DroppedOverflow: s.meta.DroppedOverflow,
		DroppedRejected: s.meta.DroppedRejected,
		DroppedExpired:  s.meta.DroppedExpired,
	}
	if oldest := s.oldest(); oldest != nil {
		st.OldestOccurred = &oldest.occurredAt
	}
	return st
}

// oldest is the pending record with the earliest occurred_at.
func (s *spool) oldest() *spoolEntry {
	var best *spoolEntry
	for i := range s.entries {
		if best == nil || s.entries[i].occurredMs < best.occurredMs {
			best = &s.entries[i]
		}
	}
	return best
}

func (s *spool) find(id string) (int, bool) {
	for i, e := range s.entries {
		if e.id == id {
			return i, true
		}
	}
	return 0, false
}

// readRecord returns the stored bytes of a pending record.
func (s *spool) readRecord(e spoolEntry) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(s.path, e.name))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != e.size {
		return nil, fmt.Errorf("spool record %s changed size", e.name)
	}
	return data, nil
}

func recordSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// recordBuilder builds the canonical bytes of a new record from its local
// sequence numbers and the spool state at creation.
type recordBuilder func(heartbeatSeq uint64, stats spoolStats) (id string, occurredMs int64, data []byte, err error)

// add creates one record durably. It first drops expired records (by
// nowMs, the corrected edge clock), then the oldest records while the new
// one would exceed the count or byte limit, with persistent counters.
func (s *spool) add(nowMs int64, heartbeat bool, build recordBuilder) (spoolEntry, error) {
	if err := s.expire(nowMs); err != nil {
		return spoolEntry{}, err
	}
	drop := 0
	var id string
	var occurredMs int64
	var data []byte
	for round := 0; ; round++ {
		stats := s.statsWithout(drop)
		var err error
		id, occurredMs, data, err = build(s.meta.HeartbeatSeq, stats)
		if err != nil {
			return spoolEntry{}, err
		}
		if int64(len(data)) > s.limits.bytes {
			return spoolEntry{}, fmt.Errorf("record of %d bytes exceeds the spool limit", len(data))
		}
		need := drop
		for need < len(s.entries) && (len(s.entries)-need+1 > s.limits.records || s.bytesWithout(need)+int64(len(data)) > s.limits.bytes) {
			need++
		}
		if need == drop || round == 3 {
			drop = need
			break
		}
		drop = need
	}

	entry := spoolEntry{seq: s.meta.NextSequence, id: id, occurredMs: occurredMs, occurredAt: formatRecordTime(occurredMs), size: int64(len(data))}
	entry.name = fmt.Sprintf("%016d-%s.json", entry.seq, id)
	var dropped []string
	for _, e := range s.entries[:drop] {
		dropped = append(dropped, e.name)
	}
	s.meta.NextSequence++
	if heartbeat {
		s.meta.HeartbeatSeq++
	}
	s.meta.DroppedOverflow += uint64(drop)
	s.meta.DropPending = dropped
	if err := s.saveMeta(); err != nil {
		return spoolEntry{}, err
	}
	if err := s.finishDrops(dropped); err != nil {
		return spoolEntry{}, err
	}
	if err := atomicWrite(s.path, entry.name, data); err != nil {
		return spoolEntry{}, err
	}
	s.entries = append(s.entries, entry)
	s.bytes += entry.size
	return entry, nil
}

func (s *spool) statsWithout(drop int) spoolStats {
	rest := &spool{entries: s.entries[drop:], bytes: s.bytesWithout(drop), meta: s.meta}
	rest.meta.DroppedOverflow += uint64(drop)
	return rest.stats()
}

func (s *spool) bytesWithout(drop int) int64 {
	b := s.bytes
	for _, e := range s.entries[:drop] {
		b -= e.size
	}
	return b
}

// expire drops records older than the age limit by the corrected clock.
func (s *spool) expire(nowMs int64) error {
	cutoff := nowMs - s.limits.maxAge.Milliseconds()
	var names []string
	for _, e := range s.entries {
		if e.occurredMs < cutoff {
			names = append(names, e.name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	s.meta.DroppedExpired += uint64(len(names))
	return s.dropCounted(names)
}

// dropRejected removes records the server answered "rejected" (not
// persisted, not to be resent) and counts them.
func (s *spool) dropRejected(ids []string) error {
	var names []string
	for _, id := range ids {
		if i, ok := s.find(id); ok {
			names = append(names, s.entries[i].name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	s.meta.DroppedRejected += uint64(len(names))
	return s.dropCounted(names)
}

// dropCounted saves the already increased counter together with the list
// of files being dropped, deletes them, then clears the list: a crash in
// between finishes the deletion on the next open without counting again.
func (s *spool) dropCounted(names []string) error {
	s.meta.DropPending = names
	if err := s.saveMeta(); err != nil {
		return err
	}
	return s.finishDrops(names)
}

func (s *spool) finishDrops(names []string) error {
	if err := s.removeFiles(names); err != nil {
		return err
	}
	if len(s.meta.DropPending) == 0 {
		return nil
	}
	s.meta.DropPending = nil
	return s.saveMeta()
}

// removeFiles deletes record files (missing ones are fine), syncs the
// directory and forgets the entries.
func (s *spool) removeFiles(names []string) error {
	if len(names) == 0 {
		return nil
	}
	gone := map[string]bool{}
	for _, name := range names {
		if err := os.Remove(filepath.Join(s.path, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
		gone[name] = true
	}
	if err := syncDir(s.path); err != nil {
		return err
	}
	kept := s.entries[:0]
	for _, e := range s.entries {
		if gone[e.name] {
			s.bytes -= e.size
			continue
		}
		kept = append(kept, e)
	}
	s.entries = kept
	return nil
}

// removeFinal deletes records that received accepted, duplicate or
// quarantined in a valid 200.
func (s *spool) removeFinal(ids []string) error {
	var names []string
	for _, id := range ids {
		if i, ok := s.find(id); ok {
			names = append(names, s.entries[i].name)
		}
	}
	return s.removeFiles(names)
}

// Batch limits of telemetry API version 1.
const (
	maxBatchRecords = 100
	maxBatchBytes   = 256 << 10
	// len(`{"format":1,"batch_id":"<36>","records":[]}`)
	batchOverhead = len(`{"format":1,"batch_id":"","records":[]}`) + 36
)

// plan returns the send order: the fresh record alone, then the backlog
// oldest-first (local sequence) in batches of at most maxRecords records
// and maxBatchBytes body bytes.
func (s *spool) plan(freshID string, maxRecords int) [][]spoolEntry {
	var batches [][]spoolEntry
	var rest []spoolEntry
	for _, e := range s.entries {
		if e.id == freshID {
			batches = append(batches, []spoolEntry{e})
			continue
		}
		rest = append(rest, e)
	}
	var cur []spoolEntry
	size := batchOverhead
	for _, e := range rest {
		add := int(e.size)
		if len(cur) > 0 {
			add++ // comma
		}
		if len(cur) > 0 && (len(cur) == maxRecords || size+add > maxBatchBytes) {
			batches = append(batches, cur)
			cur, size, add = nil, batchOverhead, int(e.size)
		}
		cur = append(cur, e)
		size += add
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

// batchBody embeds the stored record bytes verbatim.
func batchBody(batchID string, records [][]byte) []byte {
	var b bytes.Buffer
	b.WriteString(`{"format":1,"batch_id":"`)
	b.WriteString(batchID)
	b.WriteString(`","records":[`)
	b.Write(bytes.Join(records, []byte(",")))
	b.WriteString(`]}`)
	return b.Bytes()
}
