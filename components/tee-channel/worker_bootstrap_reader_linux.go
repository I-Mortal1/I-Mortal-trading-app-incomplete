//go:build linux && !android

package teechannel

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// ReadNativeWorkerBootstrap consumes and closes the owned anonymous read pipe
// on EVERY return. channelFD is borrowed, not consumed. No other goroutine may
// use/close/duplicate the barrier or replace channelFD during this call.
// The context must have a live deadline no more than 60 seconds away. Complete
// EOF, not merely a parseable prefix, is required. No unbounded helper goroutine
// is started and no input is logged. Returned metadata is NOT admission: the
// independent authority and all per-message custody checks remain mandatory.
func ReadNativeWorkerBootstrap(ctx context.Context, barrier *os.File, channelFD int, scope NativeHandoffScope) (result NativeWorkerBootstrap, err error) {
	zero := NativeWorkerBootstrap{}
	defer func() {
		if recover() != nil {
			result, err = zero, ErrDenied
		}
	}()
	if barrier == nil {
		return zero, ErrDenied
	}
	defer barrier.Close()
	if ctx == nil || ctx.Err() != nil || os.Geteuid() == 0 || channelFD < 0 ||
		scope.Grant == [32]byte{} || scope.InfoDigest == [32]byte{} {
		return zero, ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 60*time.Second {
		return zero, ErrDenied
	}
	// Retain a monotonic bound even if a trusted caller's context supplies a
	// wall-clock-only deadline. Clock rollback must not prolong this wait.
	deadline = time.Now().Add(remaining)
	fd := int(barrier.Fd())
	if fd < 0 || fd == channelFD {
		return zero, ErrDenied
	}
	var info unix.Stat_t
	var filesystem unix.Statfs_t
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if e != nil || flags&unix.O_ACCMODE != unix.O_RDONLY ||
		unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFIFO ||
		info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0 ||
		unix.Fstatfs(fd, &filesystem) != nil || filesystem.Type != unix.PIPEFS_MAGIC ||
		unix.SetNonblock(fd, true) != nil {
		return zero, ErrDenied
	}
	// Nonblocking reads plus short polls make cancellation bounded without
	// closing a borrowed descriptor or leaving a blocked reader goroutine.
	var scratch [2049]byte
	data := make([]byte, 0, 2049)
	defer func() { clear(scratch[:]); clear(data) }()
	for {
		remaining = time.Until(deadline)
		if ctx.Err() != nil || remaining <= 0 {
			return zero, ErrDenied
		}
		millis := int((remaining + time.Millisecond - 1) / time.Millisecond)
		if millis > 25 {
			millis = 25
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLHUP}}
		_, e = unix.Poll(poll, millis)
		if e == unix.EINTR {
			continue
		}
		if e != nil || poll[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 || ctx.Err() != nil || time.Until(deadline) <= 0 {
			return zero, ErrDenied
		}
		if poll[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			continue
		}
		n, e := unix.Read(fd, scratch[:2049-len(data)])
		if e == unix.EINTR || e == unix.EAGAIN || e == unix.EWOULDBLOCK {
			continue
		}
		if e != nil {
			return zero, ErrDenied
		}
		if n == 0 {
			break
		}
		data = append(data, scratch[:n]...)
		if len(data) > 2048 {
			return zero, ErrDenied
		}
	}
	metadata, e := ValidateNativeWorkerBootstrap(data, channelFD, scope)
	if e != nil || ctx.Err() != nil || time.Until(deadline) <= 0 {
		return zero, ErrDenied
	}
	return metadata, nil
}
