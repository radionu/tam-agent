//go:build linux

package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

var errBootstrap = errors.New("invalid bootstrap input or recovery state")
var bootstrapHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var bootstrapCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
var bootstrapRepo = regexp.MustCompile(`^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$`)

type bootstrapFile struct {
	Role   string `json:"role"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Source string `json:"source"`
}
type bootstrapDescriptor struct {
	Format       string          `json:"format"`
	SourceCommit string          `json:"source_commit"`
	Platform     string          `json:"platform"`
	Repository   string          `json:"repository"`
	Files        []bootstrapFile `json:"files"`
}

// parseBootstrapDescriptor validates structure, not publisher authority. The caller
// must obtain an independent trusted pin before using these hashes to authorize code.
func parseBootstrapDescriptor(b []byte) (*bootstrapDescriptor, error) {
	var d bootstrapDescriptor
	if len(b) > 64<<10 || bootstrapClosedJSON(b, &d) != nil || d.Format != "tam-edge-bootstrap/1" || !bootstrapCommit.MatchString(d.SourceCommit) || (d.Platform != "linux-amd64" && d.Platform != "linux-arm64") || !bootstrapRepo.MatchString(d.Repository) {
		return nil, errBootstrap
	}
	roles := map[string]string{"admin": "tam-edge-admin", "supervisor": "tam-edge-supervisor", "supervisor-unit": "tam-edge-supervisor@.service", "runtime-unit": "tam-edge-runtime@.service"}
	if len(d.Files) != len(roles) {
		return nil, errBootstrap
	}
	for _, part := range strings.Split(d.Repository, "/") {
		if part == "." || part == ".." {
			return nil, errBootstrap
		}
	}
	var total int64
	for _, f := range d.Files {
		name, ok := roles[f.Role]
		if !ok || name != f.Name || f.Size < 1 || f.Size > 256<<20 || !bootstrapHash.MatchString(f.SHA256) {
			return nil, errBootstrap
		}
		delete(roles, f.Role)
		u, e := url.Parse(f.Source)
		prefix := "/" + d.Repository + "/releases/download/"
		if e != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.String() != f.Source || !strings.HasPrefix(u.Path, prefix) {
			return nil, errBootstrap
		}
		parts := strings.Split(strings.TrimPrefix(u.Path, prefix), "/")
		if len(parts) != 2 || parts[0] == "" || parts[0] == "." || parts[0] == ".." || parts[1] != f.Name || strings.ContainsAny(parts[0], "\\%\x00") {
			return nil, errBootstrap
		}
		total += f.Size
		if total > 512<<20 {
			return nil, errBootstrap
		}
	}
	return &d, nil
}

// bootstrapRoot starts from an already trusted directory capability. Path/ancestor
// selection belongs to the future installer. No path traversal is accepted here.
type bootstrapRoot struct {
	f   *os.File
	uid uint32
}

func newBootstrapRoot(f *os.File, uid uint32) (*bootstrapRoot, error) {
	var s syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &s) != nil || s.Mode&syscall.S_IFMT != syscall.S_IFDIR || s.Uid != uid || s.Mode&07777 != 0700 {
		return nil, errBootstrap
	}
	return &bootstrapRoot{f, uid}, nil
}
func (d *bootstrapRoot) child(n string) (*bootstrapRoot, error) {
	if !safeName(n) {
		return nil, errBootstrap
	}
	fd, e := syscall.Openat(int(d.f.Fd()), n, syscall.O_RDONLY|syscall.O_NOATIME|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errBootstrap
	}
	f := os.NewFile(uintptr(fd), n)
	c, e := newBootstrapRoot(f, d.uid)
	if e != nil {
		f.Close()
	}
	return c, e
}

type bootstrapEvidence struct {
	Name                   string
	SHA256                 string
	Size                   int64
	Mode                   uint32
	UID, GID               uint32
	Device, Inode          uint64
	Access, Modify, Change syscall.Timespec
	// Bytes may include a private key. Never serialize or print an inventory.
	bytes []byte
}

func (d *bootstrapRoot) read(n string, max int64) (bootstrapEvidence, error) {
	var out bootstrapEvidence
	if !safeName(n) || max < 0 || max > 64<<20 {
		return out, errBootstrap
	}
	fd, e := syscall.Openat(int(d.f.Fd()), n, syscall.O_RDONLY|syscall.O_NOATIME|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return out, errBootstrap
	}
	f := os.NewFile(uintptr(fd), n)
	defer f.Close()
	var before, after syscall.Stat_t
	if syscall.Fstat(fd, &before) != nil || before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Mode&07777 != 0600 || before.Uid != d.uid || before.Nlink != 1 || before.Size > max {
		return out, errBootstrap
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max || syscall.Fstat(fd, &after) != nil || before != after || int64(len(b)) != before.Size {
		return out, errBootstrap
	}
	// Detect replacement of the directory entry as well as mutation of the inode.
	probe, e := syscall.Openat(int(d.f.Fd()), n, syscall.O_RDONLY|syscall.O_NOATIME|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return out, errBootstrap
	}
	defer syscall.Close(probe)
	var current syscall.Stat_t
	if syscall.Fstat(probe, &current) != nil || current != after {
		return out, errBootstrap
	}
	h := sha256.Sum256(b)
	return bootstrapEvidence{Name: n, SHA256: hex.EncodeToString(h[:]), Size: int64(len(b)), Mode: before.Mode, UID: before.Uid, GID: before.Gid, Device: uint64(before.Dev), Inode: before.Ino, Access: before.Atim, Modify: before.Mtim, Change: before.Ctim, bytes: b}, nil
}
func (d *bootstrapRoot) names(max int) ([]string, error) {
	// A fresh directory description avoids changing the caller's enumeration offset.
	fd, e := syscall.Openat(int(d.f.Fd()), ".", syscall.O_RDONLY|syscall.O_NOATIME|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errBootstrap
	}
	f := os.NewFile(uintptr(fd), "inventory")
	defer f.Close()
	names, e := f.Readdirnames(max + 1)
	if e != nil && e != io.EOF {
		return nil, errBootstrap
	}
	if len(names) > max {
		return nil, errBootstrap
	}
	return names, nil
}

// copyEvidence creates a new inode exclusively; failures retain partial destination
// evidence for explicit reconciliation. It never overwrites or deletes source data.
func (d *bootstrapRoot) copyEvidence(n string, src bootstrapEvidence) error {
	h := sha256.Sum256(src.bytes)
	if d.uid != uint32(os.Geteuid()) || !safeName(n) || len(src.bytes) > 64<<20 || int64(len(src.bytes)) != src.Size || hex.EncodeToString(h[:]) != src.SHA256 {
		return errBootstrap
	}
	fd, e := syscall.Openat(int(d.f.Fd()), n, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return errBootstrap
	}
	f := os.NewFile(uintptr(fd), n)
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return errBootstrap
	}
	if _, e = f.Write(src.bytes); e != nil {
		return errBootstrap
	}
	if e = f.Sync(); e != nil {
		return errBootstrap
	}
	if e = d.f.Sync(); e != nil {
		return errBootstrap
	}
	return nil
}

type bootstrapImport struct {
	state        clientState
	meta         *spoolMeta
	inventory    []bootstrapEvidence
	spoolPresent bool
}

// inspectBootstrapImport is advisory unless the caller has independently stopped
// and fenced all writers and holds the existing source lock. It never creates one.
func inspectBootstrapImport(d *bootstrapRoot, audience string) (*bootstrapImport, error) {
	if !secureAudience(audience) {
		return nil, errBootstrap
	}
	out := &bootstrapImport{}
	names, e := d.names(128)
	if e != nil {
		return nil, e
	}
	haveKey, haveState := false, false
	var rootBytes int64
	for _, n := range names {
		if n == spoolDirName {
			out.spoolPresent = true
			continue
		}
		cap := int64(16 << 10)
		switch {
		case n == keyFile:
			cap = 4 << 10
			haveKey = true
		case n == stateFile:
			haveState = true
		case n == lockFile:
			cap = 0
		case strings.HasPrefix(n, ".tmp-"):
			cap = 64 << 20
		default:
			return nil, errBootstrap
		}
		v, e := d.read(n, cap)
		if e != nil {
			return nil, e
		}
		rootBytes += v.Size
		if rootBytes > 64<<20 {
			return nil, errBootstrap
		}
		out.inventory = append(out.inventory, v)
	}
	if !haveKey || !haveState {
		return nil, errBootstrap
	}
	var keyBytes []byte
	for _, v := range out.inventory {
		if v.Name == stateFile {
			if requiredObject(v.bytes, []string{"version", "audience", "request_id", "status", "key_thumbprint", "counter", "clock_offset_seconds"}) != nil || bootstrapClosedJSON(v.bytes, &out.state) != nil {
				return nil, errBootstrap
			}
		}
		if v.Name == keyFile {
			keyBytes = v.bytes
		}
	}
	s := &out.state
	if validateState(s) != nil || s.Status != statusEnrolled || s.Audience != audience || s.Counter >= math.MaxInt64 || s.ClockOffsetSeconds < -86400 || s.ClockOffsetSeconds > 86400 {
		return nil, errBootstrap
	}
	block, rest := pem.Decode(keyBytes)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errBootstrap
	}
	k, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, errBootstrap
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok || thumbprint(key.Public().(ed25519.PublicKey)) != s.KeyThumbprint {
		return nil, errBootstrap
	}
	if !out.spoolPresent {
		return out, nil
	}
	sp, e := d.child(spoolDirName)
	if e != nil {
		return nil, e
	}
	defer sp.f.Close()
	names, e = sp.names(2*10080 + 1)
	if e != nil {
		return nil, e
	}
	var total, recordBytes int64
	records := map[uint64]bool{}
	recordIDs := map[string]bool{}
	heartbeats := map[uint64]bool{}
	heartbeatBySequence := map[uint64]uint64{}
	for _, n := range names {
		limit := int64(64 << 20)
		if n == spoolMetaFile {
			limit = 1 << 20
		} else if recordFileName.MatchString(n) {
			limit = 256 << 10
		}
		v, e := sp.read(n, limit)
		if e != nil {
			return nil, e
		}
		total += v.Size
		if total > 128<<20 {
			return nil, errBootstrap
		}
		evidence := v
		evidence.Name = spoolDirName + "/" + n
		out.inventory = append(out.inventory, evidence)
		switch {
		case n == spoolMetaFile:
			var m spoolMeta
			if requiredObject(v.bytes, []string{"version", "registration_id", "key_thumbprint", "next_sequence", "heartbeat_seq", "dropped_overflow_total", "dropped_rejected_total", "dropped_expired_total", "drop_pending"}, "drop_pending") != nil || bootstrapClosedJSON(v.bytes, &m) != nil || m.Version != 1 || m.RegistrationID != s.RegistrationID || m.KeyThumbprint != s.KeyThumbprint {
				return nil, errBootstrap
			}
			out.meta = &m
		case strings.HasPrefix(n, ".tmp-"): // Opaque interrupted-write evidence, never decoded or recovered.
		default:
			recordBytes += v.Size
			if recordBytes > 64<<20 {
				return nil, errBootstrap
			}
			parts := recordFileName.FindStringSubmatch(n)
			if parts == nil {
				return nil, errBootstrap
			}
			seq, _ := strconv.ParseUint(parts[1], 10, 64)
			c, e := canonicalJSON(v.bytes)
			if e != nil || !bytes.Equal(c, v.bytes) {
				return nil, errBootstrap
			}
			var r heartbeatRecord
			if bootstrapClosedJSON(v.bytes, &r) != nil || r.ID != parts[2] || r.Type != "heartbeat" || r.Schema != 1 || r.Body.Corrupt != nil || checkHeartbeat(&r) != nil || records[seq] || recordIDs[r.ID] || heartbeats[r.Body.Seq] {
				return nil, errBootstrap
			}
			batch, _ := json.Marshal(struct {
				Format  int               `json:"format"`
				BatchID string            `json:"batch_id"`
				Records []json.RawMessage `json:"records"`
			}{1, r.ID, []json.RawMessage{v.bytes}})
			if _, _, e := validateManagedHeartbeatBatch(batch); e != nil {
				return nil, errBootstrap
			}
			if r.Body.Seq > seq {
				return nil, errBootstrap
			}
			heartbeatBySequence[seq] = r.Body.Seq
			records[seq] = true
			recordIDs[r.ID] = true
			heartbeats[r.Body.Seq] = true
			if len(records) > 10080 {
				return nil, errBootstrap
			}
		}
	}
	if total-recordBytes > 64<<20 {
		return nil, errBootstrap
	}
	m := out.meta
	if m == nil {
		return nil, errBootstrap
	}
	for _, v := range []uint64{m.NextSequence, m.HeartbeatSeq, m.DroppedOverflow, m.DroppedRejected, m.DroppedExpired} {
		if v > maxInt53 {
			return nil, errBootstrap
		}
	}
	for seq := range records {
		if seq >= m.NextSequence {
			return nil, errBootstrap
		}
	}
	for seq := range heartbeats {
		if seq >= m.HeartbeatSeq {
			return nil, errBootstrap
		}
	}
	if m.HeartbeatSeq > m.NextSequence {
		return nil, errBootstrap
	}
	sorted := make([]uint64, 0, len(records))
	for seq := range records {
		sorted = append(sorted, seq)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for i := 1; i < len(sorted); i++ {
		if heartbeatBySequence[sorted[i]] <= heartbeatBySequence[sorted[i-1]] {
			return nil, errBootstrap
		}
	}
	pending := map[string]bool{}
	for _, n := range m.DropPending {
		if !recordFileName.MatchString(n) || pending[n] {
			return nil, errBootstrap
		}
		parts := recordFileName.FindStringSubmatch(n)
		seq, _ := strconv.ParseUint(parts[1], 10, 64)
		if seq >= m.NextSequence {
			return nil, errBootstrap
		}
		pending[n] = true
	}
	if len(pending) > 10080 || uint64(len(pending)) > m.DroppedOverflow+m.DroppedRejected+m.DroppedExpired {
		return nil, errBootstrap
	}
	return out, nil
}

func (v bootstrapEvidence) String() string { return "bootstrap file evidence (private bytes redacted)" }
func (v bootstrapImport) String() string   { return "bootstrap import (private bytes redacted)" }

// inventoryDigest binds exact bytes and captured file metadata without including
// private material in the durable journal. File order is independent of readdir.
func (v *bootstrapImport) inventoryDigest() string {
	entries := append([]bootstrapEvidence(nil), v.inventory...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	b, _ := json.Marshal(struct {
		SpoolPresent bool
		Files        []bootstrapEvidence
	}{v.spoolPresent, entries})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// encoding/json accepts case-insensitive aliases and null scalar values. Those
// are not part of the bootstrap wire encoding, even when a zero value is legal.
func bootstrapClosedJSON(b []byte, dst any) error {
	if closedJSON(b, dst) != nil || bootstrapJSONShape(b, reflect.TypeOf(dst).Elem()) != nil {
		return errBootstrap
	}
	return nil
}
func bootstrapJSONShape(b []byte, t reflect.Type) error {
	if t.Kind() == reflect.Pointer {
		if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
			return nil
		}
		return bootstrapJSONShape(b, t.Elem())
	}
	switch t.Kind() {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if json.Unmarshal(b, &fields) != nil || fields == nil {
			return errBootstrap
		}
		allowed := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			if tag == "" {
				tag = f.Name
			}
			if tag != "-" {
				allowed[tag] = f.Type
			}
		}
		for n, raw := range fields {
			typ, ok := allowed[n]
			if !ok || bootstrapJSONShape(raw, typ) != nil {
				return errBootstrap
			}
		}
	case reflect.Slice:
		// encoding/json represents []byte as a base64 string, including embedded
		// signed manifests and private pending-creation intents.
		if t.Elem().Kind() == reflect.Uint8 {
			var value []byte
			if bytes.Equal(bytes.TrimSpace(b), []byte("null")) || json.Unmarshal(b, &value) != nil {
				return errBootstrap
			}
			return nil
		}
		var items []json.RawMessage
		if json.Unmarshal(b, &items) != nil {
			return errBootstrap
		}
		for _, raw := range items {
			if bootstrapJSONShape(raw, t.Elem()) != nil {
				return errBootstrap
			}
		}
	default:
		if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
			return errBootstrap
		}
	}
	return nil
}
