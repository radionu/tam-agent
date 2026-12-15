package client

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
)

// Shared pieces of the Linux host_metrics collectors
// (docs/host-metrics-collectors.md): injectable /proc access, bounded line
// reading, strict kernel decimals and the sample key.
//
// Callable foundations (F12-S4A): only the collector executor (F12-S4I2;
// created by the managed runtime since F12-S4I3) calls these collectors.

const (
	hmProcStat    = "/proc/stat"
	hmProcMeminfo = "/proc/meminfo"
)

// hmOpenFunc opens a /proc or /sys file for reading. Tests inject fixtures;
// the default is os.Open. The CPU and memory collectors read each file
// through one open, so every sample parses the contents captured by that one
// open and read. Those contents are not an atomic snapshot
// (docs/host-metrics-collectors.md).
type hmOpenFunc func(path string) (io.ReadCloser, error)

func hmOpenProc(path string) (io.ReadCloser, error) { return os.Open(path) }

// hmSourceError is a source problem with its wire reason code.
type hmSourceError string

func (e hmSourceError) Error() string { return string(e) }

const (
	hmMalformed    = hmSourceError("malformed_source")
	hmTooLarge     = hmSourceError("source_too_large")
	hmOutOfRange   = hmSourceError("value_out_of_range")
	hmInconsistent = hmSourceError("inconsistent_source")
)

// hmReadReason maps a read or parse error to a reason code
// (^[a-z][a-z0-9_]{0,63}$). It never includes paths or values.
func hmReadReason(err error) string {
	var source hmSourceError
	switch {
	case errors.As(err, &source):
		return string(source)
	case errors.Is(err, fs.ErrPermission):
		return "permission_denied"
	case errors.Is(err, fs.ErrNotExist):
		return "source_missing"
	}
	return "read_error"
}

// hmReadLine returns the next line without its newline, io.EOF at a clean
// end of input, hmTooLarge for a line of more than the reader's buffer size,
// and hmMalformed for a final line without a newline (the kernel terminates
// every line, so that is a truncated or foreign source).
func hmReadLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	switch {
	case err == nil:
		return string(line[:len(line)-1]), nil
	case errors.Is(err, bufio.ErrBufferFull):
		return "", hmTooLarge
	case err == io.EOF && len(line) == 0:
		return "", io.EOF
	case err == io.EOF:
		return "", hmMalformed
	}
	return "", err
}

// hmDecimal parses an unsigned kernel decimal (seq_put_decimal_ull): ASCII
// digits only, no sign or leading zero, within 64 bits.
func hmDecimal(s string) (uint64, error) {
	if s == "" || len(s) > 20 || len(s) > 1 && s[0] == '0' {
		return 0, hmMalformed
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, hmMalformed
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, hmOutOfRange
	}
	return v, nil
}

// hostMetricsSampleKey identifies the configuration a sample is taken
// under. A delta collector keeps its baseline only while the key is
// unchanged, so a window never spans two items, configuration versions or
// intervals.
type hostMetricsSampleKey struct {
	ItemID    string
	ConfigSeq int64
	IntervalS int
}

var errHostMetricsKey = errors.New("host metrics: invalid sample key")

// check validates the key against the wire bounds of a fast section
// (cpu, memory, swap: interval 10 … 600 s).
func (k hostMetricsSampleKey) check() error {
	if !uuidV4.MatchString(k.ItemID) || k.ConfigSeq < 1 || k.ConfigSeq > maxInt53 ||
		k.IntervalS < int(hmFast[0]) || k.IntervalS > int(hmFast[1]) {
		return errHostMetricsKey
	}
	return nil
}
