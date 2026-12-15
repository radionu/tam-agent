//go:build linux

package client

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// managedDir holds a verified directory descriptor. All privileged mutable
// operations are relative to it; neither runtime paths nor IPC supply names.
type managedDir struct {
	f   *os.File
	uid uint32
}

func openManagedDir(path string, uid uint32, private bool) (*managedDir, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("noncanonical directory")
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	for _, name := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if name == "" {
			continue
		}
		next, e := syscall.Openat(fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
		var st syscall.Stat_t
		if e = syscall.Fstat(fd, &st); e != nil {
			syscall.Close(fd)
			return nil, e
		}
		// Ancestors must be controlled by root or the configured fixture owner.
		if (st.Uid != 0 && st.Uid != uid) || st.Mode&0022 != 0 {
			syscall.Close(fd)
			return nil, errors.New("unsafe directory ancestor")
		}
	}
	f := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if e = syscall.Fstat(fd, &st); e != nil {
		f.Close()
		return nil, e
	}
	if st.Uid != uid || (private && st.Mode&0077 != 0) {
		f.Close()
		return nil, errors.New("unsafe directory owner/mode")
	}
	return &managedDir{f, uid}, nil
}
func safeName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\x00")
}
func (d *managedDir) open(n string, flags int, mode uint32) (*os.File, error) {
	if !safeName(n) {
		return nil, errors.New("unsafe file name")
	}
	fd, e := syscall.Openat(int(d.f.Fd()), n, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, mode)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), n)
	var st syscall.Stat_t
	e = syscall.Fstat(fd, &st)
	if e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != d.uid || st.Nlink != 1 || st.Mode&07022 != 0 {
		f.Close()
		return nil, errors.New("unsafe regular file")
	}
	return f, nil
}
func (d *managedDir) read(n string, max int64) ([]byte, error) {
	f, e := d.open(n, syscall.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e == nil && int64(len(b)) > max {
		e = errors.New("file too large")
	}
	return b, e
}
func randomName() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return ".tmp-" + hex.EncodeToString(b[:])
}
func (d *managedDir) write(n string, b []byte, mode uint32) error {
	if !safeName(n) {
		return errors.New("unsafe name")
	}
	tmp := randomName()
	f, e := d.open(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer syscall.Unlinkat(int(d.f.Fd()), tmp)
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Chmod(os.FileMode(mode)); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if managedFault != nil {
		if e = managedFault("file:" + n); e != nil {
			return e
		}
	}
	if e = syscall.Renameat(int(d.f.Fd()), tmp, int(d.f.Fd()), n); e != nil {
		return e
	}
	return d.f.Sync()
}
func (d *managedDir) save(n string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return d.write(n, b, 0600)
}
func (d *managedDir) lock(n string) (*os.File, error) {
	f, e := d.open(n, syscall.O_RDWR|syscall.O_CREAT, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, fmt.Errorf("instance busy: %w", e)
	}
	return f, nil
}
func closedJSON(b []byte, v any) error {
	if e := validJSONUnicode(b); e != nil {
		return e
	}
	if e := checkDuplicateKeys(b); e != nil {
		return e
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if e := dec.Decode(v); e != nil {
		return e
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// Fault injection exists only inside this internal package's tests.
var managedFault func(string) error

// requiredObject checks presence and nullability before Go's zero-value decoding.
func requiredObject(raw []byte, names []string, nullable ...string) error {
	raw = bytes.TrimSpace(raw)
	var fields map[string]json.RawMessage
	if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &fields) != nil {
		return errors.New("object required")
	}
	for _, n := range names {
		v, ok := fields[n]
		if !ok {
			return fmt.Errorf("missing member %s", n)
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			allowed := false
			for _, p := range nullable {
				if p == n {
					allowed = true
				}
			}
			if !allowed {
				return fmt.Errorf("null member %s", n)
			}
		}
	}
	return nil
}
