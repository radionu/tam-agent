package client

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const maxResponseBytes = 1 << 20

var errRedirect = errors.New("the server answered with a redirect; the client never follows redirects with a token or proof")

// transport settings for one run.
type transport struct {
	http     *http.Client
	audience string
	// now is the clock used for proof times and for learning the server
	// offset; tests and --skew shift it.
	now func() time.Time
}

// newTransport validates the server URL (the audience) and builds an HTTPS
// client with system trust (plus an optional extra CA), TLS 1.2+, no
// verification bypass and no redirects. Plain HTTP only for a loopback
// host with --insecure-http.
func newTransport(server, caFile string, insecureHTTP bool, now func() time.Time) (*transport, error) {
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || !u.IsAbs() {
		return nil, fmt.Errorf("--server must be an absolute URL such as https://tam.example.com/api/edge/v1")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || strings.HasSuffix(server, "/") {
		return nil, errors.New("--server must not contain a query, fragment, user information or trailing slash")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !insecureHTTP {
			return nil, errors.New("plain http is refused; use https (or --insecure-http for a local test server on a loopback address)")
		}
		if !isLoopback(u.Hostname()) {
			return nil, errors.New("--insecure-http is allowed only for a loopback host (127.0.0.1, ::1, localhost)")
		}
	default:
		return nil, errors.New("--server must use https")
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s contains no PEM certificate", caFile)
		}
		tlsConfig.RootCAs = pool
	}

	return &transport{
		http: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
		},
		audience: server,
		now:      now,
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// response is a decoded server answer.
type response struct {
	status int
	body   []byte
	err    *errorBody
}

type errorBody struct {
	Error      string `json:"error"`
	Message    string `json:"message"`
	Hint       string `json:"hint,omitempty"`
	ServerTime string `json:"server_time,omitempty"`
	Supported  []int  `json:"supported,omitempty"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

// do sends one request. Network errors and redirects are returned as
// errors; any HTTP status is a response.
func (t *transport) do(method, path string, body []byte, header http.Header) (*response, error) {
	req, err := http.NewRequest(method, t.audience+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body == nil {
		req.Body = http.NoBody
		req.ContentLength = 0
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	res, err := t.http.Do(req)
	if err != nil {
		if errors.Is(err, errRedirect) {
			return nil, errRedirect
		}
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return nil, errRedirect
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	out := &response{status: res.StatusCode, body: data}
	if res.StatusCode >= 400 {
		var e errorBody
		if strictDecode(data, &e) == nil && e.Error != "" {
			out.err = &e
		}
	}
	return out, nil
}

// registrationResult is the non-secret result of enrollment, recovery and
// signed status. Pointers mark required members.
type registrationResult struct {
	Registration *struct {
		ID            *string   `json:"id"`
		Status        *string   `json:"status"`
		Roles         *[]string `json:"roles"`
		KeyThumbprint *string   `json:"key_thumbprint"`
		EnrolledAt    *string   `json:"enrolled_at"`
		Protocol      *int      `json:"protocol"`
	} `json:"registration"`
	Device *struct {
		ID   *string `json:"id"`
		Name *string `json:"name"`
	} `json:"device"`
	Customer *struct {
		ID *string `json:"id"`
	} `json:"customer"`
	ServerTime *string `json:"server_time"`
	Recovered  *bool   `json:"recovered,omitempty"`
}

// protocolTime is the wire format of protocol timestamps: UTC, whole
// seconds, "Z".
const protocolTime = "2006-01-02T15:04:05Z"

func parseProtocolTime(s string) (time.Time, error) {
	t, err := time.Parse(protocolTime, s)
	if err != nil || t.Format(protocolTime) != s {
		return time.Time{}, fmt.Errorf("%q is not a UTC protocol time (YYYY-MM-DDTHH:MM:SSZ)", s)
	}
	return t, nil
}

// permittedRoles are the roles a registration can hold (D102).
var permittedRoles = map[string]bool{"agent": true, "probe": true}

// parseResult decodes a success answer strictly and checks that it is a
// valid result for this client's key before anything is persisted or
// printed. Identity consistency with the saved state is checked by
// checkIdentity.
func parseResult(data []byte, thumb string) (*registrationResult, error) {
	var r registrationResult
	if err := strictDecode(data, &r); err != nil {
		return nil, fmt.Errorf("invalid registration result: %w", err)
	}
	reg := r.Registration
	switch {
	case reg == nil || reg.ID == nil || reg.Status == nil || reg.Roles == nil || reg.KeyThumbprint == nil || reg.EnrolledAt == nil || reg.Protocol == nil:
		return nil, errors.New("invalid registration result: registration members missing")
	case r.Device == nil || r.Device.ID == nil || r.Device.Name == nil || r.Customer == nil || r.Customer.ID == nil || r.ServerTime == nil:
		return nil, errors.New("invalid registration result: device, customer or server_time missing")
	case !uuidAny.MatchString(*reg.ID) || !uuidAny.MatchString(*r.Device.ID) || !uuidAny.MatchString(*r.Customer.ID):
		return nil, errors.New("invalid registration result: ids are not UUIDs")
	case *reg.KeyThumbprint != thumb:
		return nil, errors.New("the registration result belongs to another key; refusing it")
	case *reg.Protocol != protocolVersion:
		return nil, fmt.Errorf("unsupported protocol %d in the registration result", *reg.Protocol)
	case *reg.Status != "active" && *reg.Status != "conflicted":
		// A revoked registration is never a successful answer.
		return nil, fmt.Errorf("invalid registration result: status %q in a successful answer", *reg.Status)
	case *r.Device.Name == "":
		return nil, errors.New("invalid registration result: empty device name")
	}
	if err := validRoles(*reg.Roles); err != nil {
		return nil, fmt.Errorf("invalid registration result: %w", err)
	}
	if _, err := parseProtocolTime(*reg.EnrolledAt); err != nil {
		return nil, fmt.Errorf("invalid registration result: enrolled_at %w", err)
	}
	if _, err := parseProtocolTime(*r.ServerTime); err != nil {
		return nil, fmt.Errorf("invalid registration result: server_time %w", err)
	}
	return &r, nil
}

// validRoles: a non-empty set of permitted roles without repetition.
func validRoles(roles []string) error {
	if len(roles) == 0 {
		return errors.New("no roles")
	}
	seen := map[string]bool{}
	for _, role := range roles {
		if !permittedRoles[role] {
			return fmt.Errorf("unknown role %q", role)
		}
		if seen[role] {
			return fmt.Errorf("role %q repeated", role)
		}
		seen[role] = true
	}
	return nil
}

// checkIdentity refuses a result that contradicts the identity this
// client has already saved: every saved registration, device and customer
// id must be the one in the answer. The same key never silently becomes
// another registration (a replacement always uses a new key).
func checkIdentity(st *clientState, r *registrationResult) error {
	if st.Status == statusRevoked {
		return fmt.Errorf("this client saved registration %s as revoked, and revocation is permanent; a successful answer for it is inconsistent", st.RegistrationID)
	}
	for _, c := range []struct{ name, saved, got string }{
		{"registration", st.RegistrationID, *r.Registration.ID},
		{"device", st.DeviceID, *r.Device.ID},
		{"customer", st.CustomerID, *r.Customer.ID},
	} {
		if c.saved != "" && c.saved != c.got {
			return fmt.Errorf("the server answered with %s id %s, but this client is enrolled with %s id %s", c.name, c.got, c.name, c.saved)
		}
	}
	return nil
}

// strictDecode refuses duplicate members, wrong types and trailing data.
// Unknown members are ignored so that a newer server can add optional ones.
func strictDecode(data []byte, v any) error {
	if err := checkDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

// checkDuplicateKeys walks the JSON tokens and refuses an object with a
// repeated member name (encoding/json would silently keep the last one).
func checkDuplicateKeys(data []byte) error {
	type frame struct {
		object    bool
		expectKey bool
		keys      map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []*frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = stack[n-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if top != nil && top.object {
					top.expectKey = true
				}
				stack = append(stack, &frame{object: t == '{', expectKey: t == '{', keys: map[string]bool{}})
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		default:
			if top != nil && top.object && top.expectKey {
				key, _ := t.(string)
				if top.keys[key] {
					return fmt.Errorf("duplicate member %q", key)
				}
				top.keys[key] = true
				top.expectKey = false
				continue
			}
			valueDone()
		}
	}
}

// meta is the unauthenticated server metadata.
type meta struct {
	Service  string `json:"service"`
	Protocol struct {
		Enrollment     []int `json:"enrollment"`
		RequestSigning []int `json:"request_signing"`
	} `json:"protocol"`
	Audience   string `json:"audience"`
	ServerTime string `json:"server_time"`
	// Telemetry is present when the server has a telemetry intake URL.
	Telemetry *struct {
		URL            string `json:"url"`
		Formats        []int  `json:"formats"`
		RequestSigning []int  `json:"request_signing"`
	} `json:"telemetry,omitempty"`
}

func (t *transport) meta() (*meta, error) {
	res, err := t.do(http.MethodGet, "", nil, nil)
	if err != nil {
		return nil, err
	}
	if res.status != http.StatusOK {
		return nil, fmt.Errorf("metadata request failed with HTTP %d %s", res.status, describe(res))
	}
	var m meta
	if err := strictDecode(res.body, &m); err != nil {
		return nil, fmt.Errorf("invalid metadata: %w", err)
	}
	if m.Audience != t.audience {
		return nil, fmt.Errorf("the server's configured edge URL is %q, not %q; use the server's public edge URL", m.Audience, t.audience)
	}
	if !contains(m.Protocol.Enrollment, protocolVersion) || !contains(m.Protocol.RequestSigning, protocolVersion) {
		return nil, errors.New("the server does not support protocol version 1")
	}
	return &m, nil
}

func contains(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func describe(res *response) string {
	if res.err != nil {
		return res.err.Error + ": " + res.err.Message
	}
	return ""
}
