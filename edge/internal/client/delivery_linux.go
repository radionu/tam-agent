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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// deliveryRead refuses links, special files, hardlinks and unbounded inputs.
func deliveryRead(path string, limit int64) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, errors.New("unsafe input file")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("input too large")
	}
	return b, e
}
func deliveryWrite(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	return f.Sync()
}
func deliveryPublic(path string) (ed25519.PublicKey, error) {
	b, e := deliveryRead(path, 4096)
	if e != nil {
		return nil, e
	}
	p, rest := pem.Decode(b)
	if p == nil || p.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("PKIX public PEM required")
	}
	k, e := x509.ParsePKIXPublicKey(p.Bytes)
	if e != nil {
		return nil, e
	}
	key, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("Ed25519 required")
	}
	return key, nil
}
func deliveryInput(b []byte, key ed25519.PublicKey) (string, error) {
	if _, _, e := parseDeliveryManifest(b); e != nil {
		return "", e
	}
	h := []byte(`{"alg":"EdDSA","kid":"` + thumbprint(key) + `","typ":"tam-release+jws"}`)
	return b64.EncodeToString(h) + "." + b64.EncodeToString(b), nil
}

// DeliveryMain is an offline, explicit-file release tool. It never provisions trust.
func DeliveryMain(args []string) error {
	if len(args) == 0 {
		return errors.New("commands: key-config PUBLIC.pem OUT.json | input MANIFEST PUBLIC.pem OUT | sign MANIFEST PUBLIC.pem PRIVATE.pem OUT.jws | import MANIFEST PUBLIC.pem SIGNATURE OUT.jws | verify MANIFEST PUBLIC.pem JWS | bootstrap DESCRIPTOR BUNDLE | runtime MANIFEST BUNDLE | canonical IN OUT")
	}
	switch args[0] {
	case "key-config":
		if len(args) != 3 {
			break
		}
		key, e := deliveryPublic(args[1])
		if e != nil {
			return e
		}
		data, e := json.Marshal([]string{b64.EncodeToString(key)})
		if e != nil {
			return e
		}
		// Export only; never update Center configuration or an edge trust file.
		if e = deliveryWrite(args[2], data); e != nil {
			return e
		}
		fmt.Println("publisher kid:", thumbprint(key))
		return nil
	case "canonical":
		if len(args) != 3 {
			break
		}
		b, e := deliveryRead(args[1], 16384)
		if e != nil {
			return e
		}
		b, e = canonicalManifest(b)
		if e != nil {
			return e
		}
		if _, _, e = parseDeliveryManifest(b); e != nil {
			return e
		}
		return deliveryWrite(args[2], b)
	case "input", "sign", "import", "verify":
		n := 4
		if args[0] == "sign" || args[0] == "import" {
			n = 5
		}
		if len(args) != n {
			break
		}
		b, e := deliveryRead(args[1], 16384)
		if e != nil {
			return e
		}
		key, e := deliveryPublic(args[2])
		if e != nil {
			return e
		}
		input, e := deliveryInput(b, key)
		if e != nil {
			return e
		}
		if args[0] == "input" {
			return deliveryWrite(args[3], []byte(input))
		}
		var sig string
		if args[0] == "sign" {
			st, e := os.Lstat(args[3])
			if e != nil {
				return e
			}
			if st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
				return errors.New("private key must be owned by caller and mode 0600 or stricter")
			}
			raw, e := deliveryRead(args[3], 4096)
			if e != nil {
				return e
			}
			p, rest := pem.Decode(raw)
			if p == nil || p.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
				return errors.New("PKCS8 private PEM required")
			}
			k, e := x509.ParsePKCS8PrivateKey(p.Bytes)
			if e != nil {
				return errors.New("private key refused")
			}
			private, ok := k.(ed25519.PrivateKey)
			if !ok || !bytes.Equal(private.Public().(ed25519.PublicKey), key) {
				return errors.New("signer public key mismatch")
			}
			sig = strings.Split(input, ".")[0] + ".." + b64.EncodeToString(ed25519.Sign(private, []byte(input)))
		} else {
			raw, e := deliveryRead(args[3], 1024)
			if e != nil {
				return e
			}
			sig = string(raw)
			if args[0] == "import" { // Import either raw 64-byte signature or detached compact JWS.
				if len(raw) == ed25519.SignatureSize {
					sig = strings.Split(input, ".")[0] + ".." + b64.EncodeToString(raw)
				}
			}
		}
		if _, _, e = verifyRuntimeManifest(b, sig, map[string]ed25519.PublicKey{thumbprint(key): key}); e != nil {
			return e
		}
		if args[0] == "verify" {
			fmt.Println("signature verified; no trust installed")
			return nil
		}
		return deliveryWrite(args[4], []byte(sig))
	case "bootstrap":
		if len(args) != 3 {
			break
		}
		raw, e := deliveryRead(args[1], 65536)
		if e != nil {
			return e
		}
		d, e := parseBootstrapDescriptor(raw)
		if e != nil {
			return e
		}
		for _, f := range d.Files {
			b, e := deliveryRead(filepath.Join(args[2], f.Name), 256<<20)
			if e != nil {
				return e
			}
			if int64(len(b)) != f.Size || freshHash(b) != f.SHA256 {
				return errors.New("bootstrap bytes differ")
			}
			switch f.Role {
			case "admin", "supervisor":
				if e = freshExecutable(b, strings.TrimPrefix(d.Platform, "linux-"), f.Name, d.SourceCommit, ""); e != nil {
					return e
				}
			case "supervisor-unit":
				if string(b) != freshSupervisorUnit {
					return errors.New("unit differs")
				}
			case "runtime-unit":
				if string(b) != freshRuntimeUnit {
					return errors.New("unit differs")
				}
			}
		}
		return nil
	case "runtime":
		if len(args) != 3 {
			break
		}
		raw, e := deliveryRead(args[1], 16384)
		if e != nil {
			return e
		}
		m, _, e := parseDeliveryManifest(raw)
		if e != nil {
			return e
		}
		for _, a := range m.Artifacts {
			b, e := deliveryRead(filepath.Join(args[2], a.Name), 256<<20)
			if e != nil {
				return e
			}
			h := sha256.Sum256(b)
			if int64(len(b)) != a.Size || hex.EncodeToString(h[:]) != a.SHA256 {
				return errors.New("runtime bytes differ")
			}
			if a.OS != "linux" {
				return errors.New("delivery supports Linux only")
			}
			if e = freshExecutable(b, a.Arch, "tam-edge", m.SourceCommit, m.Version); e != nil {
				return e
			}
		}
		return nil
	}
	return errors.New("invalid command or arguments")
}
