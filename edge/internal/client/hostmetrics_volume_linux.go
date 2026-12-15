//go:build linux

package client

import (
	"errors"
	"strconv"
	"syscall"
	"unsafe"
)

// Linux volume probe: open the mount point as an O_PATH directory without
// following a final symlink, read its identity with statx (fstat when statx
// is unavailable) and its capacity with fstatfs on the same descriptor, then
// close it. The descriptor pins the mount, so identity and capacity refer to
// the same mount. Every call may block (for example on a path component of a
// hung filesystem); this function therefore runs only on a prober slot.

const (
	hmAtEmptyPath        = 0x1000 // AT_EMPTY_PATH
	hmStatxBasicStats    = 0x7ff  // STATX_BASIC_STATS
	hmStatxMntID         = 0x1000 // STATX_MNT_ID (Linux 5.8)
	hmStatxAttrMountRoot = 0x2000 // STATX_ATTR_MOUNT_ROOT (Linux 5.8)
)

// hmStatx mirrors struct statx (include/uapi/linux/stat.h), 256 bytes.
type hmStatx struct {
	Mask           uint32
	Blksize        uint32
	Attributes     uint64
	Nlink          uint32
	UID            uint32
	GID            uint32
	Mode           uint16
	_              uint16
	Ino            uint64
	Size           uint64
	Blocks         uint64
	AttributesMask uint64
	Atime          [16]byte
	Btime          [16]byte
	Ctime          [16]byte
	Mtime          [16]byte
	RdevMajor      uint32
	RdevMinor      uint32
	DevMajor       uint32
	DevMinor       uint32
	MntID          uint64
	_              [104]byte
}

func hmProbeVolume(req hmVolumeProbeRequest) (obs hmVolumeObservation) {
	if hmOPath == 0 {
		obs.Err = syscall.ENOSYS
		return
	}
	fd, err := syscall.Open(req.Point, hmOPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		obs.Err = err
		return
	}
	defer syscall.Close(fd)
	var stx hmStatx
	err = hmStatxFd(fd, &stx)
	switch {
	case err == nil:
		obs.HaveMountID = stx.Mask&hmStatxMntID != 0
		obs.MountID = stx.MntID
		obs.HaveMountRoot = stx.AttributesMask&hmStatxAttrMountRoot != 0
		obs.MountRoot = stx.Attributes&hmStatxAttrMountRoot != 0
		obs.DevMajor, obs.DevMinor = uint64(stx.DevMajor), uint64(stx.DevMinor)
	case errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.EPERM):
		// No statx (or a seccomp filter refusing it): device number only.
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			obs.Err = err
			return
		}
		obs.DevMajor, obs.DevMinor = hmDevMajor(uint64(st.Dev)), hmDevMinor(uint64(st.Dev))
	default:
		obs.Err = err
		return
	}
	var sfs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &sfs); err != nil {
		obs.Err = err
		return
	}
	obs.Frsize = int64(sfs.Frsize)
	obs.Blocks, obs.Bfree, obs.Bavail = sfs.Blocks, sfs.Bfree, sfs.Bavail
	return obs
}

func hmStatxFd(fd int, stx *hmStatx) error {
	if hmSysStatx == 0 {
		return syscall.ENOSYS
	}
	empty := [1]byte{}
	_, _, e := syscall.Syscall6(hmSysStatx, uintptr(fd), uintptr(unsafe.Pointer(&empty[0])),
		hmAtEmptyPath, hmStatxBasicStats|hmStatxMntID, uintptr(unsafe.Pointer(stx)), 0)
	if e != 0 {
		return e
	}
	return nil
}

// hmDevMajor and hmDevMinor decode a stat st_dev (the kernel's
// new_encode_dev layout, as glibc's gnu_dev_major/minor).
func hmDevMajor(dev uint64) uint64 { return dev>>8&0xfff | dev>>32&^uint64(0xfff) }

func hmDevMinor(dev uint64) uint64 { return dev&0xff | dev>>12&^uint64(0xff) }

var hmErrnoNames = map[syscall.Errno]string{
	syscall.ENOENT:       "errno_enoent",
	syscall.ENOTDIR:      "errno_enotdir",
	syscall.ELOOP:        "errno_eloop",
	syscall.EIO:          "errno_eio",
	syscall.ENOSYS:       "errno_enosys",
	syscall.EOVERFLOW:    "errno_eoverflow",
	syscall.ENAMETOOLONG: "errno_enametoolong",
	syscall.ESTALE:       "errno_estale",
	syscall.ENODEV:       "errno_enodev",
	syscall.ENXIO:        "errno_enxio",
	syscall.EINTR:        "errno_eintr",
	syscall.EAGAIN:       "errno_eagain",
	syscall.ENOMEM:       "errno_enomem",
	syscall.EINVAL:       "errno_einval",
	syscall.EBADF:        "errno_ebadf",
	syscall.ENOTCONN:     "errno_enotconn",
	syscall.ETIMEDOUT:    "errno_etimedout",
	syscall.EMFILE:       "errno_emfile",
	syscall.ENFILE:       "errno_enfile",
}

// hmErrnoReason names a probe error: errno_<name> for common errnos,
// errno_<number> for others, probe_error for a non-errno error.
func hmErrnoReason(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return "probe_error"
	}
	if name, ok := hmErrnoNames[errno]; ok {
		return name
	}
	return "errno_" + strconv.Itoa(int(errno))
}
