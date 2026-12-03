//go:build linux && !android

package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"time"
)

var registryBridgeMagic = []byte("IMREG001")

// Linux takes ownership of descriptor >= 3, even on denial. No listener/spawn or
// accepting authority is supplied. The measured factory must enable SO_PASSCRED
// on both endpoints before launching either process, to avoid uncredentialed
// packets queued before initialization. This never forwards secrets/DEKs.
func ServeRegistryBridge(ctx context.Context, descriptor int, peer RegistryBridgePeer, transport *RegistryTransport, authority RegistryBridgeAuthority) (err error) {
	if descriptor < 3 {
		return ErrDenied
	}
	file := os.NewFile(uintptr(descriptor), "registry-inherited-channel")
	if file == nil {
		return ErrDenied
	}
	defer file.Close()
	unix.CloseOnExec(descriptor)
	defer func() {
		if recover() != nil {
			err = ErrDenied
		}
	}()
	if ctx == nil || ctx.Err() != nil || os.Geteuid() == 0 || peer.ActorPID <= 0 || peer.ActorUID == 0 || peer.CreatorPID <= 0 ||
		transport == nil || !transport.config.Signer.ready() || authority == nil || transport.retired.Load() {
		return ErrDenied
	}
	// A transport instance belongs to one bridge for its entire lifetime. This
	// latch never resets, including while a cancelled callback still unwinds.
	if !transport.bridgeOwned.CompareAndSwap(false, true) {
		return ErrDenied
	}
	defer transport.retired.Store(true)
	kind, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_TYPE)
	if e != nil || kind != unix.SOCK_SEQPACKET {
		return ErrDenied
	}
	domain, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_DOMAIN)
	if e != nil || domain != unix.AF_UNIX {
		return ErrDenied
	}
	creator, e := unix.GetsockoptUcred(descriptor, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil || creator.Pid != peer.CreatorPID || creator.Uid != peer.CreatorUID {
		return ErrDenied
	}
	passcred, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_PASSCRED)
	if e != nil || passcred != 1 {
		return ErrDenied
	}
	connection, e := net.FileConn(file)
	if e != nil {
		return ErrDenied
	}
	defer connection.Close()
	channel, ok := connection.(*net.UnixConn)
	if !ok {
		return ErrDenied
	}
	stop := context.AfterFunc(ctx, func() { channel.Close() })
	defer stop()
	bootstrap, bootstrapCancel := context.WithTimeout(ctx, 5*time.Second)
	bootstrapError := approveRegistryBridge(bootstrap, authority, transport.config.Signer.binding, peer, [32]byte{})
	bootstrapExpired := bootstrap.Err() != nil
	bootstrapCancel()
	if bootstrapError != nil || bootstrapExpired {
		return ErrDenied
	}
	send := func(status byte, body []byte) error {
		if len(body) > 1024 || ctx.Err() != nil {
			return ErrDenied
		}
		packet := make([]byte, 16+len(body))
		copy(packet, registryBridgeMagic)
		packet[8] = 1
		packet[9] = status
		binary.BigEndian.PutUint32(packet[12:16], uint32(len(body)))
		copy(packet[16:], body)
		if channel.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
			return ErrDenied
		}
		n, _, e := channel.WriteMsgUnix(packet, nil, nil)
		if e != nil || n != len(packet) {
			return ErrDenied
		}
		return nil
	}
	for requests := 0; requests < 512; requests++ {
		passcred, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, unix.SO_PASSCRED)
		if e != nil || passcred != 1 {
			return ErrDenied
		}
		packet := make([]byte, 2064)
		oob := make([]byte, 256)
		if channel.SetReadDeadline(time.Now().Add(7*time.Second)) != nil {
			return ErrDenied
		}
		n, control, flags, _, e := channel.ReadMsgUnix(packet, oob)
		// Failed syscalls do not deliver ancillary records. Logical EOF may
		// accompany an actual empty packet: close any delivered rights first.
		if e != nil && !errors.Is(e, io.EOF) {
			return ErrDenied
		}
		if control < 0 || control > len(oob) {
			return ErrDenied
		}
		messages, parseError := unix.ParseSocketControlMessage(oob[:control])
		bad := parseError != nil
		credentials := 0
		for _, message := range messages {
			if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_RIGHTS {
				descriptors, rightsError := unix.ParseUnixRights(&message)
				for _, fd := range descriptors {
					_ = unix.Close(fd)
				}
				_ = rightsError
				bad = true
			} else if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_CREDENTIALS {
				credential, credentialError := unix.ParseUnixCredentials(&message)
				credentials++
				if credentialError != nil || credential.Pid != peer.ActorPID || credential.Uid != peer.ActorUID {
					bad = true
				}
			} else {
				bad = true
			}
		}
		if n == 0 && control == 0 && !bad && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0 && (e == nil || errors.Is(e, io.EOF)) && ctx.Err() == nil {
			return nil
		}
		if e != nil {
			return ErrDenied
		}
		if bad || credentials != 1 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n < 16 || n > len(packet) || !bytes.Equal(packet[:8], registryBridgeMagic) ||
			packet[8] != 1 || packet[9] != 0 || packet[10] != 0 || packet[11] != 0 || binary.BigEndian.Uint32(packet[12:16]) != uint32(n-16) ||
			!registryRequestValid(packet[16:n], transport.config.Engine) {
			return ErrDenied
		}
		body := bytes.Clone(packet[16:n])
		requestDigest := sha256.Sum256(body)
		operation, cancel := context.WithTimeout(ctx, 5*time.Second)
		if approveRegistryBridge(operation, authority, transport.config.Signer.binding, peer, requestDigest) != nil {
			cancel()
			_ = send(1, nil)
			return ErrDenied
		}
		response, exchangeError := transport.Exchange(operation, body)
		if exchangeError != nil || operation.Err() != nil || approveRegistryBridge(operation, authority, transport.config.Signer.binding, peer, requestDigest) != nil || operation.Err() != nil {
			cancel()
			_ = send(1, nil)
			return ErrDenied
		}
		cancel()
		if send(0, response) != nil {
			return ErrDenied
		}
	}
	return ErrDenied
}
