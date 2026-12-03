//go:build linux && !android

package teechannel

import (
	"context"
	"crypto/sha256"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// VerifyNativeWorkerLauncher consumes/closes the owned fd5-style image. It
// matches the actual executing inode and independently supplied public hash;
// it does not execute the file or establish release/workload authorization.
// Call only after the approved bootstrap barrier. The caller must exclusively
// transfer ownership and must not concurrently replace either descriptor.
func VerifyNativeWorkerLauncher(ctx context.Context, image *os.File, expected [32]byte) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrDenied
		}
	}()
	if image == nil {
		return ErrDenied
	}
	defer image.Close()
	if ctx == nil || ctx.Err() != nil || os.Geteuid() == 0 || expected == [32]byte{} {
		return ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 60*time.Second {
		return ErrDenied
	}
	deadline = time.Now().Add(remaining)
	fd := int(image.Fd())
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	var before unix.Stat_t
	if e != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || unix.Fstat(fd, &before) != nil ||
		before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Nlink != 1 ||
		before.Mode&0022 != 0 || before.Mode&0111 == 0 || before.Mode&06000 != 0 ||
		before.Size < 4 || before.Size > 256<<20 {
		return ErrDenied
	}
	// Open only the kernel's current-image reference, never a supplied pathname.
	selfFD, e := unix.Open("/proc/self/exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if e != nil {
		return ErrDenied
	}
	defer unix.Close(selfFD)
	var self unix.Stat_t
	if unix.Fstat(selfFD, &self) != nil || self.Dev != before.Dev || self.Ino != before.Ino {
		return ErrDenied
	}
	var magic [4]byte
	if _, e := image.ReadAt(magic[:], 0); e != nil || magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return ErrDenied
	}
	h := sha256.New()
	var buffer [64 * 1024]byte
	defer func() { clear(buffer[:]) }()
	for offset := int64(0); offset < before.Size; {
		if ctx.Err() != nil || time.Until(deadline) <= 0 {
			return ErrDenied
		}
		length := int64(len(buffer))
		if length > before.Size-offset {
			length = before.Size - offset
		}
		n, e := image.ReadAt(buffer[:length], offset)
		if e != nil || int64(n) != length {
			return ErrDenied
		}
		_, _ = h.Write(buffer[:n])
		offset += int64(n)
	}
	var extra [1]byte
	if n, e := image.ReadAt(extra[:], before.Size); n != 0 || e != io.EOF {
		return ErrDenied
	}
	var after, executing unix.Stat_t
	if unix.Fstat(fd, &after) != nil || unix.Fstat(selfFD, &executing) != nil ||
		after.Dev != before.Dev || after.Ino != before.Ino || after.Mode != before.Mode ||
		after.Uid != before.Uid || after.Gid != before.Gid || after.Nlink != before.Nlink ||
		after.Size != before.Size || after.Mtim != before.Mtim || after.Ctim != before.Ctim ||
		executing.Dev != before.Dev || executing.Ino != before.Ino || executing.Nlink != 1 ||
		ctx.Err() != nil || time.Until(deadline) <= 0 {
		return ErrDenied
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	if digest != expected {
		return ErrDenied
	}
	return nil
}

// ConsumeNativeWorkerBootstrap owns both barrier and image, which must be
// distinct from one another and the borrowed private channel. It reads the
// approved public barrier before checking/closing the launcher. It never opens
// stores or creates authority: all current per-message admission checks remain.
func ConsumeNativeWorkerBootstrap(ctx context.Context, barrier, image *os.File, channelFD int, scope NativeHandoffScope, expected [32]byte) (NativeWorkerBootstrap, error) {
	if barrier != nil {
		defer barrier.Close()
	}
	if image != nil {
		defer image.Close()
	}
	if barrier == nil || image == nil || barrier.Fd() == image.Fd() ||
		barrier.Fd() == uintptr(channelFD) || image.Fd() == uintptr(channelFD) {
		return NativeWorkerBootstrap{}, ErrDenied
	}
	metadata, e := ReadNativeWorkerBootstrap(ctx, barrier, channelFD, scope)
	if e != nil || VerifyNativeWorkerLauncher(ctx, image, expected) != nil {
		return NativeWorkerBootstrap{}, ErrDenied
	}
	return metadata, nil
}
