//go:build linux && !android

package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

func copyWorkerLaunch(p NativeWorkerLaunch) NativeWorkerLaunch {
	p.Args = append([]string(nil), p.Args...)
	return p
}

// Access time may change during verification. Identity, ownership, permissions,
// link count, size and modification/change times must retain the initial pin.
func sameWorkerImage(before, after unix.Stat_t) bool {
	return before.Nlink == 1 && after.Nlink == 1 && before.Dev == after.Dev && before.Ino == after.Ino &&
		before.Mode == after.Mode && before.Uid == after.Uid && before.Gid == after.Gid &&
		before.Size == after.Size && before.Mtim == after.Mtim && before.Ctim == after.Ctim
}

func approveWorker(ctx context.Context, fn func() error) error {
	return approveNativeAuthority(ctx, 60*time.Second, fn)
}

// Owns one already enrolled TLS session and one child, never a listener. fd 3 is
// the private SOCK_SEQPACKET channel; fd 4 is a public bootstrap barrier; fd 5
// pins the ELF launcher inode. The launcher must close fd 4/5 after bootstrap.
// No child output is captured, logged or forwarded. This does NOT implement the
// independent authority, sandbox, immutable dependency image or descendant
// containment. Those must be enforced by the independently approved launcher.
func SuperviseNativeHandoffWorker(ctx context.Context, session *ServerSession, scope NativeHandoffScope,
	launch NativeWorkerLaunch, authority NativeWorkerAuthority) (err error) {
	if session != nil {
		defer session.Close()
	}
	defer func() {
		if recover() != nil {
			err = ErrDenied
		}
	}()
	if ctx == nil || ctx.Err() != nil || session == nil || authority == nil || os.Geteuid() == 0 ||
		launch.Timeout <= 0 || launch.Timeout > 60*time.Second || scope.Grant == [32]byte{} ||
		launch.ExecutableSHA256 == [32]byte{} || len(launch.Args) > 64 ||
		!filepath.IsAbs(launch.Executable) || filepath.Clean(launch.Executable) != launch.Executable ||
		!filepath.IsAbs(launch.Directory) || filepath.Clean(launch.Directory) != launch.Directory {
		return ErrDenied
	}
	launch = copyWorkerLaunch(launch)
	total := 0
	for _, arg := range launch.Args {
		total += len(arg)
		if !utf8.ValidString(arg) || strings.IndexByte(arg, 0) >= 0 || total > 16384 {
			return ErrDenied
		}
	}
	bounded, cancel := context.WithTimeout(ctx, launch.Timeout)
	defer cancel()
	var info ServerChannelInfo
	infoDone := make(chan error, 1)
	go func() {
		value, e := session.Info()
		// The buffer belongs to this goroutine until the receive synchronizes it.
		info = value
		infoDone <- e
	}()
	select {
	case e := <-infoDone:
		if e != nil {
			return ErrDenied
		}
	case <-bounded.Done():
		return ErrDenied
	}
	digest, e := NativeHandoffInfoDigest(info)
	if e != nil || digest != scope.InfoDigest {
		return ErrDenied
	}
	fd, e := unix.Open(launch.Executable, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return ErrDenied
	}
	image := os.NewFile(uintptr(fd), "approved-native-worker-image")
	defer image.Close()
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 ||
		stat.Nlink != 1 || stat.Mode&0022 != 0 || stat.Mode&0111 == 0 || stat.Mode&06000 != 0 || stat.Size < 4 || stat.Size > 256<<20 {
		return ErrDenied
	}
	var magic [4]byte
	if _, e = image.ReadAt(magic[:], 0); e != nil || !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
		return ErrDenied
	}
	checkImage := func() bool {
		var before, after unix.Stat_t
		if unix.Fstat(fd, &before) != nil || !sameWorkerImage(stat, before) {
			return false
		}
		if _, e := image.Seek(0, io.SeekStart); e != nil {
			return false
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(image, (256<<20)+1))
		return e == nil && n == stat.Size && bytes.Equal(h.Sum(nil), launch.ExecutableSHA256[:]) &&
			unix.Fstat(fd, &after) == nil && sameWorkerImage(stat, after)
	}
	if !checkImage() || approveWorker(bounded, func() error {
		return authority.AuthorizeWorkerLaunch(bounded, info, scope, copyWorkerLaunch(launch))
	}) != nil || bounded.Err() != nil || !checkImage() {
		return ErrDenied
	}
	pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return ErrDenied
	}
	handed := false
	defer func() {
		if !handed {
			_ = unix.Close(pair[0])
		}
	}()
	child := os.NewFile(uintptr(pair[1]), "native-worker-private-channel")
	defer child.Close()
	for _, fd := range pair {
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil {
			return ErrDenied
		}
	}
	bootstrap, release, e := os.Pipe()
	if e != nil {
		return ErrDenied
	}
	defer bootstrap.Close()
	defer release.Close()
	cmd := exec.CommandContext(bounded, "/proc/self/fd/5", launch.Args...)
	cmd.Dir = launch.Directory
	cmd.Env = []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "PYTHONNOUSERSITE=1"}
	cmd.ExtraFiles = []*os.File{child, bootstrap, image}
	cmd.WaitDelay = time.Second
	// The launcher is already independently approved before it starts. Pdeathsig
	// retires this child on parent death; it is not descendant containment.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if cmd.Start() != nil {
		return ErrDenied
	}
	_ = child.Close()
	_ = bootstrap.Close()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	defer func() {
		cancel()
		_ = cmd.Process.Kill()
		select {
		case <-waited:
		case <-time.After(time.Second):
		}
	}()
	peer := NativeHandoffPeer{ActorPID: int32(cmd.Process.Pid), ActorUID: uint32(os.Geteuid()), CreatorPID: int32(os.Getpid()), CreatorUID: uint32(os.Geteuid())}
	if approveWorker(bounded, func() error {
		return authority.AuthorizeWorkerStarted(bounded, info, peer, scope, copyWorkerLaunch(launch))
	}) != nil || bounded.Err() != nil || !checkImage() {
		return ErrDenied
	}
	// Public metadata only. Never put input credentials or their hashes here.
	body, e := json.Marshal(map[string]any{"protocol": "imortal-native-worker-bootstrap-v1",
		"native_pid": os.Getpid(), "native_uid": os.Geteuid(), "worker_pid": cmd.Process.Pid, "worker_uid": os.Geteuid(),
		"creator_pid": os.Getpid(), "creator_uid": os.Geteuid(), "grant_ref": hex.EncodeToString(scope.Grant[:]), "info_digest": hex.EncodeToString(scope.InfoDigest[:])})
	if e != nil || len(body) > 2048 {
		return ErrDenied
	}
	if n, e := release.Write(body); e != nil || n != len(body) {
		return ErrDenied
	}
	_ = release.Close()
	handed = true
	served := make(chan error, 1)
	go func() { served <- ServeNativeHandoff(bounded, pair[0], peer, scope, session, authority) }()
	select {
	case e := <-served:
		if e != nil {
			return ErrDenied
		}
	case <-bounded.Done():
		return ErrDenied
	}
	select {
	case e := <-waited:
		// Restore the consumed result for the deferred single cleanup wait.
		waited <- e
		if e == nil && bounded.Err() == nil {
			return nil
		}
	case <-bounded.Done():
	}
	return ErrDenied
}
