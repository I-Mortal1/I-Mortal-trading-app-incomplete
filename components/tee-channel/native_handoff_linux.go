//go:build linux && !android

package teechannel

import (
	"bytes"
	"context"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"time"
)

var nativeHandoffMagic = []byte("IMTLS001")

// Takes ownership of an inherited, preconfigured AF_UNIX/SOCK_SEQPACKET fd and
// the native TLS session. No listener/spawn/key loading/public registry reuse.
// Both endpoints require SO_PASSCRED before launch. Only a separately approved
// same-workload factory may use this private-data boundary; UID is not attestation.
func ServeNativeHandoff(ctx context.Context, descriptor int, peer NativeHandoffPeer, scope NativeHandoffScope,
	session *ServerSession, authority NativeHandoffAuthority) (err error) {
	defer retireNativeHandoffSession(session)
	if descriptor < 3 {
		return ErrDenied
	}
	file := os.NewFile(uintptr(descriptor), "native-tls-inherited-handoff")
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
		scope.Grant == [32]byte{} || scope.InfoDigest == [32]byte{} || session == nil || authority == nil {
		return ErrDenied
	}
	for option, want := range map[int]int{unix.SO_TYPE: unix.SOCK_SEQPACKET, unix.SO_DOMAIN: unix.AF_UNIX, unix.SO_PASSCRED: 1} {
		value, e := unix.GetsockoptInt(descriptor, unix.SOL_SOCKET, option)
		if e != nil || value != want {
			return ErrDenied
		}
	}
	creator, e := unix.GetsockoptUcred(descriptor, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil || creator.Pid != peer.CreatorPID || creator.Uid != peer.CreatorUID {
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
	bounded, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	stop := context.AfterFunc(bounded, func() { _ = channel.Close(); _ = session.Close() })
	defer stop()
	deadline, _ := bounded.Deadline()
	if channel.SetDeadline(deadline) != nil {
		return ErrDenied
	}
	current := func(sequence uint32, command byte) error {
		info, e := session.Info()
		if e != nil {
			return ErrDenied
		}
		digest, e := NativeHandoffInfoDigest(info)
		if e != nil || digest != scope.InfoDigest {
			return ErrDenied
		}
		check, done := context.WithTimeout(bounded, 5*time.Second)
		defer done()
		if approveNativeAuthority(check, 5*time.Second, func() error {
			return authority.AuthorizeHandoff(check, info, peer, scope, sequence, command)
		}) != nil || check.Err() != nil {
			return ErrDenied
		}
		after, e := session.Info()
		if e != nil {
			return ErrDenied
		}
		fresh, e := NativeHandoffInfoDigest(after)
		if e != nil || fresh != scope.InfoDigest || check.Err() != nil {
			return ErrDenied
		}
		return nil
	}
	if current(0, 0) != nil {
		return ErrDenied
	}
	var traffic uint64
	for sequence := uint32(1); sequence <= 512; sequence++ {
		complete := false
		if e = func() error {
			packet := make([]byte, 52+65536+1)
			defer clear(packet)
			oob := make([]byte, 256)
			n, control, flags, _, e := channel.ReadMsgUnix(packet, oob)
			messages, parseError := unix.ParseSocketControlMessage(oob[:control])
			bad := parseError != nil
			credentials := 0
			for _, message := range messages {
				if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_RIGHTS {
					fds, _ := unix.ParseUnixRights(&message)
					for _, fd := range fds {
						unix.CloseOnExec(fd)
						_ = unix.Close(fd)
					}
					bad = true
				} else if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_CREDENTIALS {
					identity, e := unix.ParseUnixCredentials(&message)
					credentials++
					if e != nil || identity.Pid != peer.ActorPID || identity.Uid != peer.ActorUID {
						bad = true
					}
				} else {
					bad = true
				}
			}
			if e != nil || bad || credentials != 1 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n < 52 || n > 52+65536 ||
				!bytes.Equal(packet[:8], nativeHandoffMagic) || packet[8] != 1 || packet[10] != 0 || packet[11] != 0 ||
				binary.BigEndian.Uint32(packet[12:16]) != sequence || binary.BigEndian.Uint32(packet[16:20]) != uint32(n-52) ||
				!bytes.Equal(packet[20:52], scope.Grant[:]) {
				return ErrDenied
			}
			command := packet[9]
			body := packet[52:n]
			if sequence == 1 && command != 1 || sequence != 1 && command == 1 {
				return ErrDenied
			}
			if command < 1 || command > 4 || current(sequence, command) != nil {
				return ErrDenied
			}
			var response []byte
			switch command {
			case 1:
				if len(body) != 0 {
					return ErrDenied
				}
				info, e := session.Info()
				if e != nil {
					return ErrDenied
				}
				response, e = nativeHandoffInfo(info)
				if e != nil {
					return ErrDenied
				}
			case 2:
				if len(body) != 4 {
					return ErrDenied
				}
				limit := binary.BigEndian.Uint32(body)
				if limit == 0 || limit > 65536 {
					return ErrDenied
				}
				response = make([]byte, limit)
				count, e := session.Read(response)
				if e != nil {
					clear(response)
					return ErrDenied
				}
				response = response[:count]
			case 3:
				if len(body) == 0 {
					return ErrDenied
				}
				count, e := session.Write(body)
				if e != nil {
					return ErrDenied
				}
				response = make([]byte, 4)
				binary.BigEndian.PutUint32(response, uint32(count))
			case 4:
				if len(body) != 0 {
					return ErrDenied
				}
				complete = true
			}
			defer clear(response)
			traffic += uint64(len(body) + len(response))
			if traffic > 8*1024*1024 || current(sequence, command) != nil {
				return ErrDenied
			}
			out := make([]byte, 52+len(response))
			defer clear(out)
			copy(out, nativeHandoffMagic)
			out[8] = 1
			out[9] = command
			binary.BigEndian.PutUint32(out[12:16], sequence)
			binary.BigEndian.PutUint32(out[16:20], uint32(len(response)))
			copy(out[20:52], scope.Grant[:])
			copy(out[52:], response)
			written, _, e := channel.WriteMsgUnix(out, nil, nil)
			if e != nil || written != len(out) || current(sequence, command) != nil {
				return ErrDenied
			}
			if command == 4 {
				return nil
			}
			return nil
		}(); e != nil {
			return ErrDenied
		}
		if complete {
			return nil
		}
	}
	return ErrDenied
}
