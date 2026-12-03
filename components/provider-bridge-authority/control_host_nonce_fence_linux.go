//go:build linux && !android

package bridgeauthority

import (
	"bytes"
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
)

// Fixed public health record, not a nonce record. Never returned to callers.
// DIRTY is synchronized before any reservation; CLEAN only after its durable
// outcome. Unknown/torn/dirty state denies, with no automatic repair/reset.
var nonceFenceClean = [16]byte{'I', 'M', 'N', 'S', '0', '0', '0', '1', 'C', 'L', 'E', 'A', 'N', 0, 0, 0}
var nonceFenceDirty = [16]byte{'I', 'M', 'N', 'S', '0', '0', '0', '1', 'D', 'I', 'R', 'T', 'Y', 0, 0, 0}

// I_Mortal initializes only genuinely new local storage. Inspect bounded names,
// never record contents. A distinct open description preserves the storage FD's
// directory offset and flock ownership. Failure leaves a torn marker quarantined.
func (b *ControlHostDirectoryBurner) newNonceFenceDirectory() (ok bool) {
	fd, err := unix.Openat(b.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer func() {
		if unix.Close(fd) != nil {
			ok = false
		}
	}()
	var buffer [4096]byte
	seen := 0
	for attempt := 0; attempt < 4; attempt++ {
		n, err := unix.ReadDirent(fd, buffer[:])
		if err != nil {
			return false
		}
		if n == 0 {
			return seen == 1
		}
		consumed, _, names := unix.ParseDirent(buffer[:n], -1, nil)
		if consumed != n {
			return false
		}
		for _, name := range names {
			if name != ".nonce-state" || seen != 0 {
				return false
			}
			seen++
		}
	}
	return false
}

func (b *ControlHostDirectoryBurner) writeNonceFence(fd int, state [16]byte) bool {
	n, e := unix.Pwrite(fd, state[:], 0)
	ok := e == nil && n == 16
	if unix.Fsync(fd) != nil {
		ok = false
	}
	if unix.Fsync(b.fd) != nil {
		ok = false
	}
	return ok
}
func (b *ControlHostDirectoryBurner) beginNonceFence() (int, error) {
	fd, e := unix.Openat(b.fd, ".nonce-state", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL, 0600)
	created := e == nil
	if e == unix.EEXIST {
		fd, e = unix.Openat(b.fd, ".nonce-state", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}
	if e != nil {
		return -1, channel.ErrDenied
	}
	var st unix.Stat_t
	ok := unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Uid == uint32(unix.Geteuid()) && st.Nlink == 1
	if ok && created {
		ok = st.Size == 0 && b.newNonceFenceDirectory()
	} else if ok {
		var state [16]byte
		n, err := unix.Pread(fd, state[:], 0)
		ok = st.Size == 16 && err == nil && n == 16 && bytes.Equal(state[:], nonceFenceClean[:])
	}
	if !ok {
		unix.Close(fd)
		return -1, channel.ErrDenied
	}
	if !b.writeNonceFence(fd, nonceFenceDirty) {
		unix.Close(fd)
		return -1, channel.ErrDenied
	}
	return fd, nil
}
func (b *ControlHostDirectoryBurner) finishNonceFence(fd int) bool {
	if b.writeNonceFence(fd, nonceFenceClean) {
		return true
	}
	// Best effort quarantine on final acknowledgment failure. No local mechanism
	// can guarantee a write on broken storage: independent checkpoints mandatory.
	b.writeNonceFence(fd, nonceFenceDirty)
	return false
}
