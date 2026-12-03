//go:build linux && !android

package bridgeauthority

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
)

// ControlHostDirectoryBurner is trusted local authority storage only. It never
// deletes/reuses records or returns their contents. Not an app/model filesystem
// capability. Operator supplies an existing private directory outside workloads.
// File+directory fsync precede success. Partial records remain consumed. This
// does NOT provide independent anti-rollback, replicated durability, failover,
// immutable evidence, writer fencing or production deployment acceptance.
type ControlHostDirectoryBurner struct {
	mu       sync.Mutex
	fd       int
	closed   bool
	valid    bool
	poisoned bool
}

func NewControlHostDirectoryBurner(directory string) (*ControlHostDirectoryBurner, error) {
	if unix.Geteuid() == 0 || unix.Getuid() != unix.Geteuid() || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, channel.ErrDenied
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, directory, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, channel.ErrDenied
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(unix.Geteuid()) || st.Nlink < 2 || unix.Fstatfs(fd, &fs) != nil ||
		(fs.Type != unix.EXT4_SUPER_MAGIC && fs.Type != unix.XFS_SUPER_MAGIC && fs.Type != unix.BTRFS_SUPER_MAGIC) {
		unix.Close(fd)
		return nil, channel.ErrDenied
	}
	return &ControlHostDirectoryBurner{fd: fd, valid: true}, nil
}

func (b *ControlHostDirectoryBurner) BurnControlHostNonce(ctx context.Context, key, digest [32]byte) (result error) {
	if b == nil || ctx == nil || ctx.Err() != nil || key == ([32]byte{}) || digest == ([32]byte{}) {
		return channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		return channel.ErrDenied
	}
	// I_Mortal reservation admission is nonblocking within this process too.
	// A busy store denies rather than accumulating an unbounded caller queue.
	if !b.mu.TryLock() {
		return channel.ErrDenied
	}
	defer b.mu.Unlock()
	if !b.valid || b.closed || b.poisoned || ctx.Err() != nil {
		return channel.ErrDenied
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > 5*time.Second {
		return channel.ErrDenied
	}
	var dir unix.Stat_t
	if unix.Fstat(b.fd, &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Mode&07777 != 0700 || dir.Uid != uint32(unix.Geteuid()) || dir.Nlink < 2 {
		return channel.ErrDenied
	}
	// Nonblocking cross-process directory lock; contention is DENY, not retry.
	if unix.Flock(b.fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return channel.ErrDenied
	}
	defer func() {
		if unix.Flock(b.fd, unix.LOCK_UN) != nil {
			b.poisoned = true
			result = channel.ErrDenied
		}
	}()
	// Recheck before the first persistent mutation. Once a reservation starts,
	// cancellation must never skip persistence or refund its uncertain burn.
	if ctx.Err() != nil || time.Until(deadline) <= 0 {
		return channel.ErrDenied
	}
	statefd, err := b.beginNonceFence()
	if err != nil {
		b.poisoned = true
		return channel.ErrDenied
	}
	defer func() {
		if unix.Close(statefd) != nil {
			b.poisoned = true
			result = channel.ErrDenied
		}
	}()
	// Filename derives ONLY from the fixed-size public key, not a caller path.
	fd, err := unix.Openat(b.fd, hex.EncodeToString(key[:]), unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		if err != unix.EEXIST || !b.finishNonceFence(statefd) {
			b.poisoned = true
		}
		return channel.ErrDenied
	}
	// Never unlink after any error: even an empty/torn file consumes the nonce.
	record := make([]byte, 104)
	copy(record[:8], "IMNB0001")
	copy(record[8:40], key[:])
	copy(record[40:72], digest[:])
	h := sha256.Sum256(append([]byte("I-MORTAL:CONTROL-HOST-NONCE-RECORD:V1\x00"), record[:72]...))
	copy(record[72:], h[:])
	var st unix.Stat_t
	valid := unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Uid == uint32(unix.Geteuid()) && st.Nlink == 1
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
		return channel.ErrDenied
	}
	if !b.finishNonceFence(statefd) {
		b.poisoned = true
		return channel.ErrDenied
	}
	if ctx.Err() != nil {
		return channel.ErrDenied
	}
	return nil
}
func (b *ControlHostDirectoryBurner) Close() error {
	if b == nil {
		return channel.ErrDenied
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.valid || b.closed {
		return channel.ErrDenied
	}
	b.closed = true
	if unix.Close(b.fd) != nil {
		return channel.ErrDenied
	}
	return nil
}
