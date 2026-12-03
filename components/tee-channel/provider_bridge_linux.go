//go:build linux && !android

package teechannel

import (
	"context"
	"crypto/sha256"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"time"
)

// Takes ownership of one inherited descriptor >=3, including on denial. The
// measured nonroot factory must enable PASSCRED on BOTH endpoints before launch.
// Exact native actor/creator pins and independently current approval are mandatory.
// One public request/receipt only; no listener, secret forwarding or retry.
func ServeProviderAdmissionBridge(ctx context.Context, descriptor int, peer RegistryBridgePeer, p *ProviderAdmissionTransport, a ProviderBridgeAuthority) (err error) {
	if descriptor < 3 {
		return ErrDenied
	}
	file := os.NewFile(uintptr(descriptor), "provider-admission-inherited-channel")
	if file == nil {
		return ErrDenied
	}
	defer file.Close()
	defer func() {
		if recover() != nil {
			err = ErrDenied
		}
	}()
	if p == nil || !p.state.CompareAndSwap(0, 2) {
		return ErrDenied
	}
	defer p.state.Store(3)
	if ctx == nil || ctx.Err() != nil || os.Geteuid() == 0 || peer.ActorPID <= 0 || peer.ActorPID == int32(os.Getpid()) || peer.ActorUID == 0 || peer.CreatorPID <= 0 || peer.CreatorUID == 0 || a == nil {
		return ErrDenied
	}
	flags, e := unix.FcntlInt(uintptr(descriptor), unix.F_GETFD, 0)
	if e != nil || flags&unix.FD_CLOEXEC == 0 {
		return ErrDenied
	}
	mode, e := unix.FcntlInt(uintptr(descriptor), unix.F_GETFL, 0)
	if e != nil || mode&unix.O_ACCMODE != unix.O_RDWR || mode&unix.O_NONBLOCK != 0 {
		return ErrDenied
	}
	kind, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_TYPE)
	if e != nil || kind != unix.SOCK_SEQPACKET {
		return ErrDenied
	}
	domain, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if e != nil || domain != unix.AF_UNIX {
		return ErrDenied
	}
	var original unix.Stat_t
	if unix.Fstat(descriptor, &original) != nil || original.Uid != peer.CreatorUID {
		return ErrDenied
	}
	profile := func() bool {
		var now unix.Stat_t
		creator, e := unix.GetsockoptUcred(descriptor, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil || creator.Pid != peer.CreatorPID || creator.Uid != peer.CreatorUID || unix.Fstat(descriptor, &now) != nil || now.Dev != original.Dev || now.Ino != original.Ino || now.Mode != original.Mode || now.Uid != original.Uid {
			return false
		}
		passcred, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_PASSCRED)
		return e == nil && passcred == 1
	}
	if !profile() {
		return ErrDenied
	}
	operation, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	connection, e := net.FileConn(file)
	if e != nil {
		return ErrDenied
	}
	defer connection.Close()
	channel, ok := connection.(*net.UnixConn)
	if !ok {
		return ErrDenied
	}
	stop := context.AfterFunc(operation, func() { _ = channel.Close() })
	defer stop()
	deadline, _ := operation.Deadline()
	if channel.SetDeadline(deadline) != nil {
		return ErrDenied
	}
	packet := make([]byte, 189)
	control := make([]byte, 256)
	n, ancillary, receivedFlags, _, readError := channel.ReadMsgUnix(packet, control)
	// Parse successfully delivered controls even on EOF/empty packets, so every
	// received SCM_RIGHTS descriptor closes before denial. Go's Linux recvmsg uses
	// MSG_CMSG_CLOEXEC; no received descriptor can become an inheritable capability.
	if readError != nil && !errors.Is(readError, io.EOF) {
		return ErrDenied
	}
	if ancillary < 0 || ancillary > len(control) {
		return ErrDenied
	}
	messages, parseError := unix.ParseSocketControlMessage(control[:ancillary])
	bad := parseError != nil
	credentials := 0
	for _, message := range messages {
		if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_RIGHTS {
			fds, _ := unix.ParseUnixRights(&message)
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
			bad = true
		} else if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_CREDENTIALS {
			sender, e := unix.ParseUnixCredentials(&message)
			credentials++
			if e != nil || sender.Pid != peer.ActorPID || sender.Uid != peer.ActorUID {
				bad = true
			}
		} else {
			bad = true
		}
	}
	if readError != nil || bad || credentials != 1 || receivedFlags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n != 188 || operation.Err() != nil || !profile() {
		return ErrDenied
	}
	digest := sha256.Sum256(packet[:188])
	if approveProviderBridge(operation, a, p.config.Signer.binding, peer, p.config.Role, digest) != nil || !profile() {
		return ErrDenied
	}
	response, e := p.exchangeProvider(operation, packet[:188], true)
	if e != nil || len(response) != 96 || approveProviderBridge(operation, a, p.config.Signer.binding, peer, p.config.Role, digest) != nil || operation.Err() != nil || !profile() {
		return ErrDenied
	}
	count, _, e := channel.WriteMsgUnix(response, nil, nil)
	if e != nil || count != 96 || operation.Err() != nil || !profile() {
		return ErrDenied
	}
	return nil
}
