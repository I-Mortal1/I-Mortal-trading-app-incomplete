//go:build linux && !android

package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
	"io"
	"net"
	"os"
	"time"
)

// ServeExecutionRegistryIPC owns and retires one inherited backend socket and
// transport. No listener, executable/path/env lookup or signing capability.
func ServeExecutionRegistryIPC(ctx context.Context, fd int, peer channel.RegistryBridgePeer, n *RegistryNetworkExchange, a ExecutionRegistryIPCApproval) (err error) {
	if fd < 3 {
		return channel.ErrDenied
	}
	file := os.NewFile(uintptr(fd), "execution-registry-inherited")
	if file == nil {
		return channel.ErrDenied
	}
	defer file.Close()
	unix.CloseOnExec(fd)
	defer func() {
		if recover() != nil {
			err = channel.ErrDenied
		}
	}()
	if ctx == nil || ctx.Err() != nil || os.Geteuid() == 0 || peer.ActorPID <= 0 || peer.ActorUID == 0 || peer.CreatorPID <= 0 || peer.CreatorUID == 0 || n == nil || n.network == nil || a == nil || !n.ipcOwned.CompareAndSwap(false, true) {
		return channel.ErrDenied
	}
	defer n.ipcRetired.Store(true)
	for option, expected := range map[int]int{unix.SO_TYPE: unix.SOCK_SEQPACKET, unix.SO_DOMAIN: unix.AF_UNIX, unix.SO_PASSCRED: 1, unix.SO_ACCEPTCONN: 0} {
		value, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option)
		if e != nil || value != expected {
			return channel.ErrDenied
		}
	}
	creator, e := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil || creator.Pid != peer.CreatorPID || creator.Uid != peer.CreatorUID {
		return channel.ErrDenied
	}
	connection, e := net.FileConn(file)
	if e != nil {
		return channel.ErrDenied
	}
	defer connection.Close()
	endpoint, ok := connection.(*net.UnixConn)
	if !ok {
		return channel.ErrDenied
	}
	stop := context.AfterFunc(ctx, func() { endpoint.Close() })
	defer stop()
	bootstrap, cancel := context.WithTimeout(ctx, 5*time.Second)
	digest := sha256.Sum256([]byte("I-MORTAL:EXECUTION-REGISTRY-IPC:V1\x00"))
	approved := executionRegistryApproved(bootstrap, a, n.network.binding, peer, digest)
	expired := bootstrap.Err() != nil
	cancel()
	if approved != nil || expired {
		return channel.ErrDenied
	}
	for count := 0; count < 512; count++ {
		if value, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED); e != nil || value != 1 {
			return channel.ErrDenied
		}
		packet, oob := make([]byte, 4125), make([]byte, 256)
		if endpoint.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
			return channel.ErrDenied
		}
		size, control, flags, _, e := endpoint.ReadMsgUnix(packet, oob)
		if e != nil && !errors.Is(e, io.EOF) {
			return channel.ErrDenied
		}
		if control < 0 || control > len(oob) {
			return channel.ErrDenied
		}
		messages, parse := unix.ParseSocketControlMessage(oob[:control])
		bad := parse != nil
		credentials := 0
		for _, message := range messages {
			if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_RIGHTS {
				fds, _ := unix.ParseUnixRights(&message)
				for _, right := range fds {
					unix.Close(right)
				}
				bad = true
			} else if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_CREDENTIALS {
				credentials++
				value, ce := unix.ParseUnixCredentials(&message)
				if ce != nil || value.Pid != peer.ActorPID || value.Uid != peer.ActorUID {
					bad = true
				}
			} else {
				bad = true
			}
		}
		if size == 0 && control == 0 && !bad && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0 && (e == nil || errors.Is(e, io.EOF)) && ctx.Err() == nil {
			return nil
		}
		if e != nil || bad || credentials != 1 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || size < 29 || size > 4124 || !bytes.Equal(packet[:8], []byte("IMRKQ001")) || bytes.Equal(packet[8:24], make([]byte, 16)) || binary.BigEndian.Uint32(packet[24:28]) != uint32(size-28) {
			return channel.ErrDenied
		}
		operation, retire := context.WithTimeout(ctx, 5*time.Second)
		body := bytes.Clone(packet[28:size])
		hash := sha256.New()
		hash.Write([]byte("I-MORTAL:EXECUTION-REGISTRY-IPC:V1\x00"))
		hash.Write(body)
		var bound [32]byte
		copy(bound[:], hash.Sum(nil))
		if executionRegistryApproved(operation, a, n.network.binding, peer, bound) != nil || operation.Err() != nil {
			retire()
			return channel.ErrDenied
		}
		response, exchangeError := n.Exchange(operation, body)
		if exchangeError != nil || operation.Err() != nil || executionRegistryApproved(operation, a, n.network.binding, peer, bound) != nil || operation.Err() != nil || len(response) == 0 || len(response) > 16384 {
			retire()
			return channel.ErrDenied
		}
		reply := make([]byte, 28+len(response))
		copy(reply[:8], "IMRKR001")
		copy(reply[8:24], packet[8:24])
		binary.BigEndian.PutUint32(reply[24:28], uint32(len(response)))
		copy(reply[28:], response)
		deadline, _ := operation.Deadline()
		if endpoint.SetWriteDeadline(deadline) != nil {
			retire()
			return channel.ErrDenied
		}
		written, _, writeError := endpoint.WriteMsgUnix(reply, nil, nil)
		expired := operation.Err() != nil
		retire()
		if writeError != nil || written != len(reply) || expired {
			return channel.ErrDenied
		}
	}
	return channel.ErrDenied
}
