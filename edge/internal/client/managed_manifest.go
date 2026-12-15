//go:build linux

package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var semverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

type runtimeVersion struct {
	core [3]int64
	pre  []string
}

func parseRuntimeVersion(s string) (runtimeVersion, error) {
	v := runtimeVersion{}
	m := semverPattern.FindStringSubmatch(s)
	if len(s) > 64 || m == nil {
		return v, errors.New("invalid SemVer")
	}
	for i := 0; i < 3; i++ {
		n, e := strconv.ParseInt(m[i+1], 10, 64)
		if e != nil {
			return v, e
		}
		v.core[i] = n
	}
	if m[4] != "" {
		v.pre = strings.Split(m[4], ".")
		for _, p := range v.pre {
			if digits(p) && len(p) > 1 && p[0] == '0' {
				return v, errors.New("leading zero prerelease")
			}
		}
	}
	return v, nil
}
func digits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}
func cmpText(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
func (a runtimeVersion) compare(b runtimeVersion) int {
	for i := range a.core {
		if a.core[i] < b.core[i] {
			return -1
		}
		if a.core[i] > b.core[i] {
			return 1
		}
	}
	if len(a.pre) == 0 && len(b.pre) > 0 {
		return 1
	}
	if len(b.pre) == 0 && len(a.pre) > 0 {
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, y := a.pre[i], b.pre[i]
		if x == y {
			continue
		}
		xn, yn := digits(x), digits(y)
		if xn && yn {
			if len(x) < len(y) {
				return -1
			}
			if len(x) > len(y) {
				return 1
			}
			return cmpText(x, y)
		}
		if xn {
			return -1
		}
		if yn {
			return 1
		}
		return cmpText(x, y)
	}
	if len(a.pre) < len(b.pre) {
		return -1
	}
	if len(a.pre) > len(b.pre) {
		return 1
	}
	return 0
}

type runtimeStateFormat struct {
	Reads  []int `json:"reads"`
	Writes int   `json:"writes"`
}
type runtimeArtifact struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type runtimeManifest struct {
	Format           int                `json:"format"`
	Product          string             `json:"product"`
	Version          string             `json:"version"`
	SourceCommit     string             `json:"source_commit"`
	CreatedAt        string             `json:"created_at"`
	EdgeProtocol     []int              `json:"edge_protocol"`
	TelemetrySchemas []int              `json:"telemetry_schemas"`
	UpdateProtocol   int                `json:"update_protocol"`
	StateFormat      runtimeStateFormat `json:"state_format"`
	UpgradeFromMin   *string            `json:"upgrade_from_min"`
	Artifacts        []runtimeArtifact  `json:"artifacts"`
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var artifactNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func validIntList(v []int) bool {
	if len(v) == 0 || len(v) > 16 {
		return false
	}
	seen := map[int]bool{}
	for _, n := range v {
		if n < 0 || n > 1000 || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}
func canonicalManifest(b []byte) ([]byte, error) {
	// Manifest numbers are integers. Preserve signed-int64 decimal bytes;
	// telemetry's floating-point JCS number conversion is inappropriate here.
	if e := validJSONUnicode(b); e != nil {
		return nil, e
	}
	if e := checkDuplicateKeys(b); e != nil {
		return nil, e
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if e := dec.Decode(&v); e != nil {
		return nil, e
	}
	var out bytes.Buffer
	var write func(any) error
	write = func(v any) error {
		switch x := v.(type) {
		case json.Number:
			n, e := strconv.ParseInt(string(x), 10, 64)
			if e != nil {
				return e
			}
			out.WriteString(strconv.FormatInt(n, 10))
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sortUTF16(keys)
			out.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					out.WriteByte(',')
				}
				writeJCSString(&out, k)
				out.WriteByte(':')
				if e := write(x[k]); e != nil {
					return e
				}
			}
			out.WriteByte('}')
		case []any:
			out.WriteByte('[')
			for i, z := range x {
				if i > 0 {
					out.WriteByte(',')
				}
				if e := write(z); e != nil {
					return e
				}
			}
			out.WriteByte(']')
		default:
			return writeCanonical(&out, v)
		}
		return nil
	}
	if e := write(v); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}
func sortUTF16(keys []string) {
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && lessUTF16(keys[j], keys[j-1]); j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
}
func canonicalB64(s string) ([]byte, error) {
	b, e := b64.DecodeString(s)
	if e != nil || b64.EncodeToString(b) != s {
		return nil, errors.New("noncanonical base64url")
	}
	return b, nil
}
func verifyRuntimeManifest(b []byte, sig string, trust map[string]ed25519.PublicKey) (runtimeManifest, string, error) {
	var m runtimeManifest
	fail := func(s string) (runtimeManifest, string, error) { return m, "", errors.New(s) }
	if len(b) > 16384 || len(sig) > 1024 || len(trust) == 0 || len(trust) > 2 {
		return fail("manifest size/trust")
	}
	p := strings.Split(sig, ".")
	if len(p) != 3 || p[1] != "" {
		return fail("detached signature required")
	}
	h, e := canonicalB64(p[0])
	if e != nil {
		return fail("signature header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if closedJSON(h, &hdr) != nil || hdr.Alg != "EdDSA" || hdr.Typ != "tam-release+jws" {
		return fail("signature header")
	}
	key := trust[hdr.Kid]
	s, e := canonicalB64(p[2])
	if e != nil || len(key) != 32 || thumbprint(key) != hdr.Kid || len(s) != 64 || !ed25519.Verify(key, []byte(p[0]+"."+b64.EncodeToString(b)), s) {
		return fail("publisher signature refused")
	}
	return parseDeliveryManifest(b)
}

// parseDeliveryManifest shares the signed runtime contract with offline preparation.
// Structural validity conveys no publisher authority.
func parseDeliveryManifest(b []byte) (runtimeManifest, string, error) {
	var m runtimeManifest
	fail := func(s string) (runtimeManifest, string, error) { return m, "", errors.New(s) }
	if len(b) > 16384 {
		return fail("manifest size")
	}
	c, e := canonicalManifest(b)
	if e != nil || !bytes.Equal(c, b) {
		return fail("manifest not canonical")
	}
	if e = closedJSON(b, &m); e != nil {
		return fail("manifest schema")
	}
	// Explicit required-member check rejects absent nullable fields as well.
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(b, &fields)
	if len(fields) != 11 {
		return fail("manifest members")
	}
	for _, n := range []string{"format", "product", "version", "source_commit", "created_at", "edge_protocol", "telemetry_schemas", "update_protocol", "state_format", "upgrade_from_min", "artifacts"} {
		if _, ok := fields[n]; !ok {
			return fail("missing member")
		}
	}
	if m.Format != 1 || m.Product != "tam-edge-runtime" || !commitPattern.MatchString(m.SourceCommit) {
		return fail("manifest identity")
	}
	v, e := parseRuntimeVersion(m.Version)
	if e != nil {
		return fail("version")
	}
	t, e := time.Parse("2006-01-02T15:04:05Z", m.CreatedAt)
	if e != nil || t.Format("2006-01-02T15:04:05Z") != m.CreatedAt {
		return fail("created_at")
	}
	if !validIntList(m.EdgeProtocol) || !validIntList(m.TelemetrySchemas) || !validIntList(m.StateFormat.Reads) || m.UpdateProtocol != 1 || !contains(m.EdgeProtocol, 1) || !contains(m.TelemetrySchemas, 1) || !contains(m.StateFormat.Reads, 1) || m.StateFormat.Writes != 1 {
		return fail("incompatible protocol/state")
	}
	if m.UpgradeFromMin != nil {
		min, e := parseRuntimeVersion(*m.UpgradeFromMin)
		if e != nil || min.compare(v) > 0 {
			return fail("upgrade_from_min")
		}
	}
	if len(m.Artifacts) == 0 || len(m.Artifacts) > 16 {
		return fail("artifacts")
	}
	seen := map[string]bool{}
	names := map[string]bool{}
	for _, a := range m.Artifacts {
		id := a.OS + "/" + a.Arch
		if (a.OS != "linux" && a.OS != "windows") || (a.Arch != "amd64" && a.Arch != "arm64") || !artifactNamePattern.MatchString(a.Name) || strings.Contains(a.Name, "..") || a.Size < 1 || a.Size > 256<<20 || !digestPattern.MatchString(a.SHA256) || seen[id] || names[a.Name] {
			return fail("artifact")
		}
		seen[id] = true
		names[a.Name] = true
	}
	sum := sha256.Sum256(b)
	return m, hex.EncodeToString(sum[:]), nil
}
func compatibleUpgrade(m runtimeManifest, current, highest string, currentDigest, targetDigest string) error {
	v, e := parseRuntimeVersion(m.Version)
	if e != nil {
		return e
	}
	for _, s := range []string{current, highest} {
		if s == "" {
			continue
		}
		old, e := parseRuntimeVersion(s)
		if e != nil {
			return e
		}
		n := v.compare(old)
		if n < 0 {
			return errors.New("downgrade refused")
		}
		if n == 0 && currentDigest != targetDigest {
			return errors.New("equal precedence conflict")
		}
	}
	if m.UpgradeFromMin != nil {
		min, _ := parseRuntimeVersion(*m.UpgradeFromMin)
		old, e := parseRuntimeVersion(current)
		if e != nil || old.compare(min) < 0 {
			return errors.New("below upgrade minimum")
		}
	}
	return nil
}
