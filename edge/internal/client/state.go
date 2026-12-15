package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Client state directory (F04 contract §7.1):
//
//	.lock          exclusive flock held for the whole command
//	identity.key   PKCS#8 PEM Ed25519 private key (0600)
//	state.json     strict schema (0600)
//
// Every write goes to a temporary file in the same directory, is synced,
// renamed over the target and the directory is synced. Partial or
// inconsistent state is an error: the client never silently creates a new
// identity, because the server may already hold a committed enrollment for
// the old key.

const (
	keyFile   = "identity.key"
	stateFile = "state.json"
	lockFile  = ".lock"

	statusPending  = "pending"
	statusEnrolled = "enrolled"
	statusRevoked  = "revoked"
	statusFailed   = "failed"
)

var errNoState = errors.New("no client state")

type clientState struct {
	Version            int    `json:"version"`
	Audience           string `json:"audience"`
	RequestID          string `json:"request_id"`
	EnrollmentToken    string `json:"enrollment_token,omitempty"`
	Status             string `json:"status"`
	RegistrationID     string `json:"registration_id,omitempty"`
	DeviceID           string `json:"device_id,omitempty"`
	CustomerID         string `json:"customer_id,omitempty"`
	KeyThumbprint      string `json:"key_thumbprint"`
	Counter            uint64 `json:"counter"`
	ClockOffsetSeconds int64  `json:"clock_offset_seconds"`
	Failure            string `json:"failure,omitempty"`
}

// stateDir is an opened and exclusively locked state directory.
type stateDir struct {
	path string
	lock *os.File
}

// openStateDir creates the directory if needed (0700), refuses unsafe
// permissions and takes the exclusive lock. A second process fails at once.
func openStateDir(path string) (*stateDir, error) {
	if path == "" {
		return nil, errors.New("--state-dir is required")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	if err := checkPrivate(path, true); err != nil {
		return nil, err
	}
	lock, err := lockExclusive(filepath.Join(path, lockFile))
	if err != nil {
		return nil, err
	}
	return &stateDir{path: path, lock: lock}, nil
}

func (d *stateDir) Close() error {
	return d.lock.Close()
}

// load returns the validated key and state. errNoState when neither file
// exists; any other inconsistency is an error that needs "reset --confirm".
func (d *stateDir) load(audience string) (ed25519.PrivateKey, *clientState, error) {
	keyPath := filepath.Join(d.path, keyFile)
	statePath := filepath.Join(d.path, stateFile)
	_, keyErr := os.Stat(keyPath)
	_, stateErr := os.Stat(statePath)

	switch {
	case os.IsNotExist(keyErr) && os.IsNotExist(stateErr):
		return nil, nil, errNoState
	case os.IsNotExist(keyErr) || os.IsNotExist(stateErr):
		return nil, nil, fmt.Errorf("partial client state in %s (only one of %s and %s exists). The client writes both before it sends an enrollment, so a run probably stopped before sending; the files alone cannot prove that (a file may also have been lost later). The client does not create a new identity by itself. Ask an administrator to check the device's edge registration in the Console and revoke anything left from this client, issue a new link, then run \"reset --confirm\" and enroll again", d.path, keyFile, stateFile)
	case keyErr != nil:
		return nil, nil, keyErr
	case stateErr != nil:
		return nil, nil, stateErr
	}

	for _, p := range []string{keyPath, statePath} {
		if err := checkPrivate(p, false); err != nil {
			return nil, nil, err
		}
	}

	key, err := readKey(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("corrupt %s: %w", keyFile, err)
	}
	st, err := readState(statePath)
	if err != nil {
		return nil, nil, fmt.Errorf("corrupt %s: %w", stateFile, err)
	}
	if got := thumbprint(key.Public().(ed25519.PublicKey)); got != st.KeyThumbprint {
		return nil, nil, fmt.Errorf("inconsistent client state: %s does not match the key thumbprint in %s", keyFile, stateFile)
	}
	if audience != "" && st.Audience != audience {
		return nil, nil, fmt.Errorf("this state belongs to server %s, not %s", st.Audience, audience)
	}
	return key, st, nil
}

// create persists a new key and its pending state durably, key first.
func (d *stateDir) create(key ed25519.PrivateKey, st *clientState) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := d.writeFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return err
	}
	return d.save(st)
}

func (d *stateDir) save(st *clientState) error {
	if err := validateState(st); err != nil {
		return fmt.Errorf("refusing to save invalid state: %w", err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return d.writeFile(stateFile, append(data, '\n'))
}

// reset removes the identity and state (not the lock file), and the
// heartbeat spool of that identity: its records must never be sent under a
// later registration.
func (d *stateDir) reset() ([]string, error) {
	var removed []string
	spoolPath := filepath.Join(d.path, spoolDirName)
	if info, err := os.Lstat(spoolPath); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is not a directory; refusing to reset", spoolPath)
		}
		if err := os.RemoveAll(spoolPath); err != nil {
			return nil, err
		}
		removed = append(removed, spoolDirName+"/")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	entries, err := os.ReadDir(d.path)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if name == keyFile || name == stateFile || strings.HasPrefix(name, ".tmp-") {
			if err := os.Remove(filepath.Join(d.path, name)); err != nil {
				return removed, err
			}
			removed = append(removed, name)
		}
	}
	return removed, syncDir(d.path)
}

// writeFile: temporary file in the same directory, fsync, rename, fsync dir.
func (d *stateDir) writeFile(name string, data []byte) error {
	return atomicWrite(d.path, name, data)
}

// beforeRename is a test-only fault hook called after the temporary file
// is complete and synced and before it is renamed into place. Always nil
// in the program.
var beforeRename func(tmpPath string) error

// atomicWrite writes dir/name through a 0600 temporary file in dir, fsync,
// rename and a directory fsync. A crash leaves either the old file or the
// new one, never a partial file under name.
func atomicWrite(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".tmp-"+name+"-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if beforeRename != nil {
		if err := beforeRename(tmpName); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func readKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("not a single PKCS#8 PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return key, nil
}

func readState(path string) (*clientState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := checkDuplicateKeys(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st clientState
	if err := dec.Decode(&st); err != nil {
		return nil, err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("unexpected data after the state object")
	}
	return &st, validateState(&st)
}

func validateState(st *clientState) error {
	if st.Version != 1 {
		return fmt.Errorf("unsupported state version %d", st.Version)
	}
	if st.Audience == "" {
		return errors.New("audience missing")
	}
	if !uuidV4.MatchString(st.RequestID) {
		return errors.New("request_id is not a UUID v4")
	}
	if raw, err := b64.DecodeString(st.KeyThumbprint); err != nil || len(raw) != 32 {
		return errors.New("key_thumbprint is invalid")
	}
	switch st.Status {
	case statusPending:
		if err := validToken(st.EnrollmentToken); err != nil {
			return fmt.Errorf("pending state without a valid enrollment token: %w", err)
		}
	case statusEnrolled, statusRevoked:
		if !uuidAny.MatchString(st.RegistrationID) || !uuidAny.MatchString(st.DeviceID) || !uuidAny.MatchString(st.CustomerID) {
			return errors.New("registration_id/device_id/customer_id missing or invalid")
		}
		if st.EnrollmentToken != "" {
			return errors.New("an enrolled state must not keep the enrollment token")
		}
	case statusFailed:
		if st.EnrollmentToken != "" {
			return errors.New("a failed state must not keep the enrollment token")
		}
	default:
		return fmt.Errorf("unknown status %q", st.Status)
	}
	// Ids are saved only together with the enrolled status.
	if (st.Status == statusPending || st.Status == statusFailed) && (st.RegistrationID != "" || st.DeviceID != "" || st.CustomerID != "") {
		return fmt.Errorf("a %s state must not hold registration, device or customer ids", st.Status)
	}
	return nil
}
