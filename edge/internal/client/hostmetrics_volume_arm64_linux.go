//go:build linux && arm64

package client

const (
	hmSysStatx = 291      // statx(2) on arm64 (asm-generic)
	hmOPath    = 0x200000 // O_PATH (asm-generic)
)
