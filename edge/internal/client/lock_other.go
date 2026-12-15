//go:build !linux

package client

import (
	"errors"
	"os"
)

// The F04 test client protects its state with Linux file modes and
// flock(2). Owner-only protection and locking on other platforms (Windows
// ACLs in particular) are not verified, so they are refused rather than
// presented as protected.
var errPlatform = errors.New("the TAM edge test client supports Linux only; state protection on this platform is not verified")

func lockExclusive(string) (*os.File, error) { return nil, errPlatform }

func checkPrivate(string, bool) error { return errPlatform }

func platformSupported() error { return errPlatform }
