//go:build linux && !android

package stagedreplay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sync"
	"time"

	"errors"
	"golang.org/x/sys/unix"
)

// I_Mortal local staged replay storage, not independently accepted admission.
var ErrDenied = errors.New("staged replay denied")

// LocalDirectoryBurner is trusted local authority storage only. It never
// deletes/reuses records or returns their contents. Not an app/model filesystem
// capability. Operator supplies an existing private directory outside workloads.
// File+directory fsync precede success. Partial records remain consumed. This
// does NOT provide independent anti-rollback, replicated durability, failover,
// immutable evidence, writer fencing or production deployment acceptance.
type LocalDirectoryBurner struct {
	mu       sync.Mutex
	fd       int
	closed   bool
	valid    bool
	poisoned bool
}

func NewLocalDirectoryBurner(directory string) (*LocalDirectoryBurner, error) {
	if unix.Geteuid() == 0 || unix.Getgid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, ErrDenied
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, directory, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, ErrDenied
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(unix.Geteuid()) || st.Gid != uint32(unix.Getegid()) || st.Nlink < 2 || unix.Fstatfs(fd, &fs) != nil ||
		(fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.XFS_SUPER_MAGIC && fs.Type != unix.BTRFS_SUPER_MAGIC) {
		unix.Close(fd)
		return nil, ErrDenied
	}
	return &LocalDirectoryBurner{fd: fd, valid: true}, nil
}

// DirectoryPin identifies independently admitted private authority storage.
// It is public metadata, never a path or approval learned from a request.
type DirectoryPin struct {
	Device, Inode uint64
	UID, GID      uint32
}

// directoryPinned checks public metadata only; it reads no directory records.
func directoryPinned(fd int, pin DirectoryPin) bool {
	if unix.Geteuid() == 0 || unix.Getgid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() || pin.Device == 0 || pin.Inode == 0 || pin.UID != uint32(unix.Geteuid()) || pin.GID != uint32(unix.Getegid()) {
		return false
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if e != nil || flags&unix.FD_CLOEXEC == 0 {
		return false
	}
	mode, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if e != nil || mode&unix.O_ACCMODE != unix.O_RDONLY || mode&unix.O_PATH != 0 {
		return false
	}
	return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&07777 == 0700 && st.Uid == pin.UID && st.Gid == pin.GID && uint64(st.Dev) == pin.Device && st.Ino == pin.Inode && st.Nlink >= 2 && unix.Fstatfs(fd, &fs) == nil && (fs.Type == unix.EXT4_SUPER_MAGIC || fs.Type == unix.XFS_SUPER_MAGIC || fs.Type == unix.BTRFS_SUPER_MAGIC)
}

// NewLocalDirectoryBurnerFromFD5 is the I_Mortal trusted bootstrap-only storage
// handoff. Fixed FD5 must be readonly, CLOEXEC, private 0700, non-O_PATH and on a
// supported persistent filesystem. No path/descriptor selector is exposed.
// openat(".") creates a distinct open file description: dup would share flock
// ownership and let independent handles bypass cross-process exclusion.
// Caller FD5 is preserved; Close owns only the new handle. This is LOCAL storage,
// not independent replicated durability, anti-rollback or writer acceptance.
func NewLocalDirectoryBurnerFromFD5(pin DirectoryPin) (*LocalDirectoryBurner, error) {
	if !directoryPinned(5, pin) {
		return nil, ErrDenied
	}
	fd, e := unix.Openat(5, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, ErrDenied
	}
	if !directoryPinned(5, pin) || !directoryPinned(fd, pin) {
		unix.Close(fd)
		return nil, ErrDenied
	}
	return &LocalDirectoryBurner{fd: fd, valid: true}, nil
}

func (b *LocalDirectoryBurner) Burn(ctx context.Context, key, digest [32]byte) (result error) {
	if b == nil || unix.Geteuid() == 0 || unix.Getgid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() || ctx == nil || ctx.Err() != nil || key == ([32]byte{}) || digest == ([32]byte{}) {
		return ErrDenied
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		return ErrDenied
	}
	// I_Mortal reservation admission is nonblocking within this process too.
	// A busy store denies rather than accumulating an unbounded caller queue.
	if !b.mu.TryLock() {
		return ErrDenied
	}
	defer b.mu.Unlock()
	if !b.valid || b.closed || b.poisoned || ctx.Err() != nil {
		return ErrDenied
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > 5*time.Second {
		return ErrDenied
	}
	var dir unix.Stat_t
	if unix.Fstat(b.fd, &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Mode&07777 != 0700 || dir.Uid != uint32(unix.Geteuid()) || dir.Gid != uint32(unix.Getegid()) || dir.Nlink < 2 {
		return ErrDenied
	}
	// Nonblocking cross-process directory lock; contention is DENY, not retry.
	if unix.Flock(b.fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrDenied
	}
	defer func() {
		if unix.Flock(b.fd, unix.LOCK_UN) != nil {
			b.poisoned = true
			result = ErrDenied
		}
	}()
	// Recheck before the first persistent mutation. Once a reservation starts,
	// cancellation must never skip persistence or refund its uncertain burn.
	if ctx.Err() != nil || time.Until(deadline) <= 0 {
		return ErrDenied
	}
	statefd, err := b.beginNonceFence()
	if err != nil {
		b.poisoned = true
		return ErrDenied
	}
	defer func() {
		if unix.Close(statefd) != nil {
			b.poisoned = true
			result = ErrDenied
		}
	}()
	// Filename derives ONLY from the fixed-size public key, not a caller path.
	fd, err := unix.Openat(b.fd, hex.EncodeToString(key[:]), unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		if err != unix.EEXIST || !b.finishNonceFence(statefd) {
			b.poisoned = true
		}
		return ErrDenied
	}
	// Never unlink after any error: even an empty/torn file consumes the nonce.
	record := make([]byte, 104)
	copy(record[:8], "IMSB0001")
	copy(record[8:40], key[:])
	copy(record[40:72], digest[:])
	h := sha256.Sum256(append([]byte("I_MORTAL:STAGED-RECEIVER-NONCE-RECORD:V1\x00"), record[:72]...))
	copy(record[72:], h[:])
	var st unix.Stat_t
	valid := unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Uid == uint32(unix.Geteuid()) && st.Gid == uint32(unix.Getegid()) && st.Nlink == 1
	if valid {
		n, e := unix.Write(fd, record)
		valid = e == nil && n == len(record)
	}
	// Try to persist even a partial reservation after an earlier failure. Neither
	// sync may be skipped merely because write/metadata/file sync failed.
	if unix.Fsync(fd) != nil {
		valid = false
	}
	if unix.Close(fd) != nil {
		valid = false
	}
	if unix.Fsync(b.fd) != nil {
		valid = false
	}
	if !valid {
		// This handle must not authorize unrelated requests after uncertain I/O.
		// A fresh handle is NOT a repair: independent reconciliation is mandatory.
		b.poisoned = true
		return ErrDenied
	}
	if !b.finishNonceFence(statefd) {
		b.poisoned = true
		return ErrDenied
	}
	if ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}
func (b *LocalDirectoryBurner) Close() error {
	if b == nil {
		return ErrDenied
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.valid || b.closed {
		return ErrDenied
	}
	b.closed = true
	if unix.Close(b.fd) != nil {
		return ErrDenied
	}
	return nil
}
