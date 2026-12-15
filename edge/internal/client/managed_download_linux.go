//go:build linux

package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var artifactHosts = map[string]bool{"github.com": true, "objects.githubusercontent.com": true, "release-assets.githubusercontent.com": true}

func validateArtifactURL(raw, repo, name string, initial bool) error {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !artifactHosts[u.Hostname()] || u.Host != u.Hostname() {
		return errors.New("artifact origin refused")
	}
	if initial {
		if u.Host != "github.com" || u.RawQuery != "" || u.RawPath != "" || !strings.HasPrefix(u.Path, "/"+repo+"/releases/download/") {
			return errors.New("artifact path refused")
		}
		parts := strings.Split(strings.TrimPrefix(u.Path, "/"+repo+"/releases/download/"), "/")
		if len(parts) != 2 || parts[0] == "" || parts[0] == "." || parts[0] == ".." || parts[1] != name {
			return errors.New("artifact asset refused")
		}
	}
	return nil
}
func publicArtifactIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2002::/16"} {
		_, n, _ := net.ParseCIDR(s)
		if n.Contains(ip) {
			return false
		}
	}
	return true
}
func newArtifactHTTP() *http.Client {
	tr := &http.Transport{Proxy: nil, DisableCompression: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second, MaxConnsPerHost: 2}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(address)
		if e != nil {
			return nil, e
		}
		ips, e := net.DefaultResolver.LookupIPAddr(ctx, host)
		if e != nil || len(ips) == 0 {
			return nil, errors.New("artifact DNS failed")
		}
		for _, ip := range ips {
			if !publicArtifactIP(ip.IP) {
				return nil, errors.New("artifact DNS refused")
			}
		}
		d := net.Dialer{Timeout: 10 * time.Second}
		c, e := d.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		if e != nil {
			return nil, e
		}
		return &idleArtifactConn{c}, nil
	}
	return &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("artifact redirect limit")
		}
		req.Header.Del("Referer")
		return validateArtifactURL(req.URL.String(), "", "", false)
	}}
}

type idleArtifactConn struct{ net.Conn }

func (c *idleArtifactConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	return c.Conn.Read(p)
}

var errArtifactBusy = errors.New("artifact preparation busy")

type resumeState struct {
	Format int    `json:"format"`
	Digest string `json:"digest"`
	Hash   string `json:"hash"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
	ETag   string `json:"etag"`
	Count  int64  `json:"count"`
}

func strongETag(s string) bool {
	if len(s) < 2 || len(s) > 512 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		if s[i] < 0x21 || s[i] == '"' || s[i] == 0x7f {
			return false
		}
	}
	return true
}
func diskReserve(d *managedDir, remaining int64) error {
	var s syscall.Statfs_t
	if e := syscall.Fstatfs(int(d.f.Fd()), &s); e != nil {
		return e
	}
	free := uint64(s.Bavail) * uint64(s.Bsize)
	capacity := s.Blocks * uint64(s.Bsize)
	reserve := max(uint64(64<<20), capacity/20) + (4 << 20)
	if remaining < 0 || free < reserve+uint64(remaining) {
		return errors.New("disk reserve")
	}
	return nil
}
func (b *managedBroker) download(ctx context.Context, g *policyGrant) (*os.File, error) {
	// One bounded preparation call; retries never renew its end-to-end deadline.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	name := g.Ref.Digest + ".part"
	meta := g.Ref.Digest + ".resume"
	f, e := b.staging.open(name, syscall.O_RDWR|syscall.O_CREAT, 0600)
	if e != nil {
		return nil, e
	}
	// The partial descriptor is also the cross-process lease. Keep it open
	// through installation; never unlink or replace this inode.
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		if errors.Is(e, syscall.EWOULDBLOCK) {
			return nil, errArtifactBusy
		}
		return nil, e
	}
	success := false
	defer func() {
		if !success {
			f.Close()
		}
	}()
	expected := resumeState{Format: 1, Digest: g.Ref.Digest, Hash: g.Artifact.SHA256, Size: g.Artifact.Size, URL: *g.Policy.Target.Artifact.URL}
	saved := expected
	raw, e := b.staging.read(meta, 4096)
	if e == nil {
		if closedJSON(raw, &saved) != nil || saved.Format != 1 || saved.Digest != expected.Digest || saved.Hash != expected.Hash || saved.Size != expected.Size || saved.URL != expected.URL || saved.Count < 0 || saved.Count > saved.Size {
			return nil, errors.New("resume metadata corrupt")
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	info, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if info.Size() < saved.Count {
		return nil, errors.New("partial shorter than durable count")
	}
	if saved.Count != saved.Size && !strongETag(saved.ETag) {
		saved = expected
	}
	if e = f.Truncate(saved.Count); e != nil {
		return nil, e
	}
	for attempt := 0; attempt < 3 && saved.Count < saved.Size; attempt++ {
		if e = diskReserve(b.staging, saved.Size-saved.Count); e != nil {
			return nil, e
		}
		if e = diskReserve(b.control, 0); e != nil {
			return nil, e
		}
		req, e := http.NewRequestWithContext(ctx, "GET", saved.URL, nil)
		if e != nil {
			return nil, errors.New("artifact URL")
		}
		req.Header.Set("Accept-Encoding", "identity")
		if saved.Count > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", saved.Count))
			req.Header.Set("If-Range", saved.ETag)
		}
		res, e := b.artifactHTTP.Do(req)
		if e != nil {
			continue
		}
		if res.Header.Get("Content-Encoding") != "" && res.Header.Get("Content-Encoding") != "identity" {
			res.Body.Close()
			return nil, errors.New("artifact encoding")
		}
		etag := res.Header.Get("ETag")
		if res.StatusCode == 200 {
			saved.Count = 0
			saved.ETag = etag
			if e = f.Truncate(0); e != nil {
				res.Body.Close()
				return nil, e
			}
		} else if res.StatusCode == 206 && saved.Count > 0 && strongETag(etag) && etag == saved.ETag && res.Header.Get("Content-Range") == fmt.Sprintf("bytes %d-%d/%d", saved.Count, saved.Size-1, saved.Size) {
		} else {
			res.Body.Close()
			saved = expected
			_ = f.Truncate(0)
			if e = b.staging.save(meta, &saved); e != nil {
				return nil, e
			}
			continue
		}
		remaining := saved.Size - saved.Count
		if res.ContentLength > remaining || res.ContentLength >= 0 && res.ContentLength != remaining {
			res.Body.Close()
			return nil, errors.New("artifact content length")
		}
		if _, e = f.Seek(saved.Count, io.SeekStart); e != nil {
			res.Body.Close()
			return nil, e
		}
		buf := make([]byte, 64<<10)
		reader := io.LimitReader(res.Body, remaining+1)
		var readErr error
		for {
			n, re := reader.Read(buf)
			if n > 0 {
				if int64(n) > saved.Size-saved.Count {
					readErr = errors.New("artifact too large")
					break
				}
				if e = diskReserve(b.staging, saved.Size-saved.Count); e != nil {
					readErr = e
					break
				}
				wn, we := f.Write(buf[:n])
				if we != nil || wn != n {
					readErr = errors.New("artifact write")
					break
				}
				if e = f.Sync(); e != nil {
					readErr = e
					break
				}
				saved.Count += int64(n)
				if e = b.staging.save(meta, &saved); e != nil {
					readErr = e
					break
				}
			}
			if re != nil {
				if re != io.EOF {
					readErr = re
				}
				break
			}
			if ctx.Err() != nil {
				readErr = ctx.Err()
				break
			}
		}
		res.Body.Close()
		if readErr != nil {
			if saved.Count == saved.Size || ctx.Err() != nil {
				_ = f.Truncate(0)
				if e = b.staging.save(meta, &expected); e != nil {
					return nil, e
				}
				return nil, errors.New("artifact incomplete/overflow")
			}
			if !strongETag(saved.ETag) {
				saved = expected
				_ = f.Truncate(0)
				if e = b.staging.save(meta, &saved); e != nil {
					return nil, e
				}
			}
			continue
		}
		if saved.Count != saved.Size {
			continue
		}
	}
	if saved.Count != saved.Size {
		return nil, errors.New("artifact retries exhausted")
	}
	if e = hashArtifact(f, g.Artifact); e != nil {
		_ = f.Truncate(0)
		_ = b.staging.save(meta, &expected)
		return nil, e
	}
	if e = f.Sync(); e != nil {
		return nil, e
	}
	success = true
	return f, nil
}
func hashArtifact(f *os.File, a runtimeArtifact) error {
	st, e := f.Stat()
	if e != nil || st.Size() != a.Size {
		return errors.New("artifact size")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return e
	}
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(f, a.Size+1)); e != nil {
		return e
	}
	if hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("artifact hash")
	}
	return nil
}
func releaseName(r releaseRef) string { return r.Digest + "-linux-" + runtimeArch() + ".tam-edge" }
func runtimeArch() string             { return hostArch }
func (b *managedBroker) verifyRelease(r releaseRef) error {
	m, d, e := verifyRuntimeManifest(r.Manifest, r.Signature, b.trust)
	if e != nil || d != r.Digest {
		return errors.New("release publisher/digest refused")
	}
	var a runtimeArtifact
	for _, x := range m.Artifacts {
		if x.OS == "linux" && x.Arch == runtimeArch() {
			a = x
		}
	}
	if a.Size == 0 {
		return errors.New("release platform")
	}
	f, e := b.releases.open(releaseName(r), syscall.O_RDONLY, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Mode().Perm() != 0555 {
		return errors.New("release mode")
	}
	return hashArtifact(f, a)
}
func (b *managedBroker) install(g *policyGrant, f *os.File) error {
	lock, e := b.releases.lock("install.lock")
	if e != nil {
		if errors.Is(e, syscall.EWOULDBLOCK) {
			return errArtifactBusy
		}
		return e
	}
	defer lock.Close()
	if existing, e := b.releases.open(releaseName(g.Ref), syscall.O_RDONLY, 0); e == nil {
		existing.Close()
		return b.verifyRelease(g.Ref)
	} else if !os.IsNotExist(e) {
		return e
	}
	if e = hashArtifact(f, g.Artifact); e != nil {
		return e
	}
	if e = diskReserve(b.releases, g.Artifact.Size); e != nil {
		return e
	}
	tmp := randomName()
	out, e := b.releases.open(tmp, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer out.Close()
	defer syscall.Unlinkat(int(b.releases.f.Fd()), tmp)
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	if managedFault != nil {
		if e = managedFault("install:before-copy"); e != nil {
			return e
		}
	}
	if _, e = io.CopyN(out, f, g.Artifact.Size); e != nil {
		return e
	}
	if e = out.Chmod(0555); e != nil {
		return e
	}
	// Validate the actual copied bytes before giving them an immutable name.
	if e = hashArtifact(out, g.Artifact); e != nil {
		return e
	}
	info, e := out.Stat()
	if e != nil || info.Mode().Perm() != 0555 {
		return errors.New("release temp mode")
	}
	if e = out.Sync(); e != nil {
		return e
	}
	if e = syscall.Renameat(int(b.releases.f.Fd()), tmp, int(b.releases.f.Fd()), releaseName(g.Ref)); e != nil {
		return e
	}
	if e = b.releases.f.Sync(); e != nil {
		return e
	}
	return b.verifyRelease(g.Ref)
}
func symlinkAt(target string, fd int, name string) error {
	t, e := syscall.BytePtrFromString(target)
	if e != nil {
		return e
	}
	n, e := syscall.BytePtrFromString(name)
	if e != nil {
		return e
	}
	_, _, errno := syscall.Syscall(syscall.SYS_SYMLINKAT, uintptr(unsafe.Pointer(t)), uintptr(fd), uintptr(unsafe.Pointer(n)))
	if errno != 0 {
		return errno
	}
	return nil
}
func readlinkAt(fd int, name string) (string, error) {
	n, e := syscall.BytePtrFromString(name)
	if e != nil {
		return "", e
	}
	buf := make([]byte, 4096)
	count, _, errno := syscall.Syscall6(syscall.SYS_READLINKAT, uintptr(fd), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno != 0 {
		return "", errno
	}
	if count >= uintptr(len(buf)) {
		return "", errors.New("link too long")
	}
	return string(buf[:count]), nil
}
func (b *managedBroker) switchLink(r releaseRef) error {
	if e := b.verifyRelease(r); e != nil {
		return e
	}
	target := b.releases.f.Name() + "/" + releaseName(r)
	// Existing links are accepted only for the recorded current/prior/target.
	old, e := readlinkAt(int(b.links.f.Fd()), "current")
	if e == nil {
		valid := false
		for _, ref := range []releaseRef{b.j.Current, b.j.Previous, b.j.Target} {
			if ref.Digest != "" && old == b.releases.f.Name()+"/"+releaseName(ref) {
				valid = true
			}
		}
		if !valid {
			return errors.New("unexpected current link")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	tmp := randomName()
	if e = symlinkAt(target, int(b.links.f.Fd()), tmp); e != nil {
		return e
	}
	defer syscall.Unlinkat(int(b.links.f.Fd()), tmp)
	if e = syscall.Renameat(int(b.links.f.Fd()), tmp, int(b.links.f.Fd()), "current"); e != nil {
		return e
	}
	if e = b.links.f.Sync(); e != nil {
		return e
	}
	if managedFault != nil {
		return managedFault("link")
	}
	return nil
}
