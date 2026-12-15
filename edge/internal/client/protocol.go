package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// TAM edge JWS protocol, version 1: compact JWS (RFC 7515) with alg EdDSA
// (RFC 8037) over Ed25519 (RFC 8032). This is the TAM protocol over
// standard primitives, not OAuth/DPoP.

const (
	protocolVersion = 1
	typEnroll       = "tam-enroll+jwt"
	typRequest      = "tam-edge-req+jwt"
	tokenPrefix     = "tamenr_"
)

var (
	b64          = base64.RawURLEncoding
	uuidV4       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	uuidAny      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tokenPattern = regexp.MustCompile(`^tamenr_[A-Za-z0-9_-]{43}$`)
)

// Member order of these structs is the wire order; it matches the
// published interoperability vectors.

type enrollHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Ver int    `json:"ver"`
}

type requestHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Ver int    `json:"ver"`
	Kid string `json:"kid"`
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

type clientInfo struct {
	AgentVersion string `json:"agent_version,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	OS           string `json:"os,omitempty"`
	OSVersion    string `json:"os_version,omitempty"`
	Arch         string `json:"arch,omitempty"`
	MachineFP    string `json:"machine_fp,omitempty"`
}

type enrollPayload struct {
	Aud             string      `json:"aud"`
	RequestID       string      `json:"request_id"`
	EnrollmentToken string      `json:"enrollment_token"`
	JWK             jwk         `json:"jwk"`
	Iat             int64       `json:"iat"`
	Client          *clientInfo `json:"client,omitempty"`
}

type requestPayload struct {
	Aud string `json:"aud"`
	Htm string `json:"htm"`
	Htu string `json:"htu"`
	Bsh string `json:"bsh"`
	Iat int64  `json:"iat"`
	Jti string `json:"jti"`
	Ctr uint64 `json:"ctr"`
	Mfp string `json:"mfp,omitempty"`
}

// marshal encodes like the server-side vectors: no HTML escaping, no
// trailing newline.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// signCompact returns header.payload.signature for the given JSON texts.
func signCompact(key ed25519.PrivateKey, header, payload []byte) string {
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	return input + "." + b64.EncodeToString(ed25519.Sign(key, []byte(input)))
}

func signJSON(key ed25519.PrivateKey, header, payload any) (string, error) {
	h, err := marshal(header)
	if err != nil {
		return "", err
	}
	p, err := marshal(payload)
	if err != nil {
		return "", err
	}
	return signCompact(key, h, p), nil
}

// thumbprint is the RFC 7638 JWK SHA-256 thumbprint of an Ed25519 key.
func thumbprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + b64.EncodeToString(pub) + `"}`))
	return b64.EncodeToString(sum[:])
}

func bodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return b64.EncodeToString(sum[:])
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}

// machineFingerprint hides the raw machine id and keeps fingerprints of
// different registrations unlinkable: SHA-256(machine id || thumbprint).
func machineFingerprint(machineID []byte, thumb string) string {
	id := bytes.TrimSpace(machineID)
	if len(id) == 0 {
		return ""
	}
	sum := sha256.Sum256(append(append([]byte{}, id...), []byte(thumb)...))
	return hex.EncodeToString(sum[:])
}

func validToken(token string) error {
	if !tokenPattern.MatchString(token) {
		return errors.New("the enrollment token has the wrong format (expected tamenr_ followed by 43 characters)")
	}
	raw, err := b64.DecodeString(token[len(tokenPrefix):])
	if err != nil || len(raw) != 32 || b64.EncodeToString(raw) != token[len(tokenPrefix):] {
		return errors.New("the enrollment token is not canonical")
	}
	return nil
}
