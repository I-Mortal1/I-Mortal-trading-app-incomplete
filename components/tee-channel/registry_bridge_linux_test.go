//go:build linux && !android

package teechannel

import (
	"bytes"
	"context"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

type registryBridgeAuthorityFixture struct {
	calls   atomic.Int32
	denyAt  int32
	panicAt int32
}

func (a *registryBridgeAuthorityFixture) AuthorizeRegistryBridge(_ context.Context, _ Binding, _ RegistryBridgePeer, _ [32]byte) error {
	n := a.calls.Add(1)
	if n == a.panicAt {
		panic("software bridge authority failure")
	}
	if n == a.denyAt {
		return ErrDenied
	}
	return nil
}
func registrySocketPair(t *testing.T) [2]int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range pair {
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil {
			t.Fatal("passcred failed")
		}
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	}
	return pair
}
func registryFrame(body []byte) []byte {
	frame := make([]byte, 16+len(body))
	copy(frame, []byte("IMREG001"))
	frame[8] = 1
	binary.BigEndian.PutUint32(frame[12:16], uint32(len(body)))
	copy(frame[16:], body)
	return frame
}

// SendmsgN adds a dummy payload byte for ancillary-only sends. Exercise the
// actual Linux zero-payload packet instead, including real transferred handles.
func registryEmptyControlSend(fd int, control []byte) error {
	vector := unix.Iovec{}
	message := unix.Msghdr{Iov: &vector, Iovlen: 1, Control: &control[0]}
	message.SetControllen(len(control))
	_, _, e := unix.Syscall(unix.SYS_SENDMSG, uintptr(fd), uintptr(unsafe.Pointer(&message)), unix.MSG_NOSIGNAL)
	runtime.KeepAlive(control)
	runtime.KeepAlive(vector)
	if e != 0 {
		return e
	}
	return nil
}
func registryPeer() RegistryBridgePeer {
	return RegistryBridgePeer{ActorPID: int32(os.Getpid()), ActorUID: uint32(os.Geteuid()), CreatorPID: int32(os.Getpid()), CreatorUID: uint32(os.Geteuid())}
}
func TestRegistryBridgeCredentialsFramingAndRevocation(t *testing.T) {
	for _, mode := range []string{"ok", "wrong-actor", "wrong-creator", "rights", "oversize", "bad-frame", "deny-before", "deny-after", "panic-after", "empty", "empty-rights", "empty-truncated-control", "passcred-off"} {
		t.Run(mode, func(t *testing.T) {
			transport, _, _, _, _, count := registryHTTPFixture(t, "ok")
			pair := registrySocketPair(t)
			defer func() {
				if pair[0] >= 0 {
					unix.Close(pair[0])
				}
			}()
			peer := registryPeer()
			if mode == "passcred-off" {
				if unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_PASSCRED, 0) != nil {
					t.Fatal("fixture option failed")
				}
			}
			authority := &registryBridgeAuthorityFixture{}
			if mode == "wrong-actor" {
				peer.ActorPID++
			}
			if mode == "wrong-creator" {
				peer.CreatorPID++
			}
			if mode == "deny-before" {
				authority.denyAt = 2
			}
			if mode == "deny-after" {
				authority.denyAt = 3
			}
			if mode == "panic-after" {
				authority.panicAt = 3
			}
			done := make(chan error, 1)
			go func() { done <- ServeRegistryBridge(context.Background(), pair[1], peer, transport, authority) }()
			frame := registryFrame(registryRequestFixture())
			if mode == "empty" || mode == "empty-rights" || mode == "empty-truncated-control" {
				frame = nil
			}
			if mode == "oversize" {
				frame = registryFrame(bytes.Repeat([]byte("x"), 3000))
			}
			if mode == "bad-frame" {
				frame[0] ^= 1
			}
			var rights []byte
			pipe := [2]int{-1, -1}
			if mode == "rights" || mode == "empty-rights" || mode == "empty-truncated-control" {
				if unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC) != nil {
					t.Fatal("pipe failed")
				}
				defer unix.Close(pipe[0])
				rights = unix.UnixRights(pipe[1])
				if mode == "empty-truncated-control" {
					fds := make([]int, 100)
					for i := range fds {
						fds[i] = pipe[1]
					}
					rights = unix.UnixRights(fds...)
				}
			}
			var sendError error
			if mode == "empty-rights" || mode == "empty-truncated-control" {
				sendError = registryEmptyControlSend(pair[0], rights)
			} else {
				_, sendError = unix.SendmsgN(pair[0], frame, rights, nil, unix.MSG_NOSIGNAL)
			}
			if pipe[1] >= 0 {
				unix.Close(pipe[1])
			}
			if sendError != nil && !((mode == "wrong-creator" || mode == "passcred-off") && sendError == unix.EPIPE) {
				t.Fatal(sendError)
			}
			response := make([]byte, 1040)
			n, _, _, _, _ := unix.Recvmsg(pair[0], response, make([]byte, 256), 0)
			if mode == "ok" {
				if n != 18 || !bytes.Equal(response[:n], registryFrame([]byte("{}"))) {
					t.Fatal("bridge response mismatch")
				}
				unix.Close(pair[0])
				pair[0] = -1
			} else if n > 0 && (n != 16 || response[9] != 1) {
				t.Fatal("failure echoed data")
			}
			err := <-done
			if (mode == "ok") != (err == nil) {
				t.Fatalf("unexpected bridge outcome: %v", err)
			}
			if !transport.retired.Load() {
				t.Fatal("bridge transport not retired")
			}
			expected := int32(0)
			if mode == "ok" || mode == "deny-after" || mode == "panic-after" {
				expected = 1
			}
			if count.Load() != expected {
				t.Fatal("unexpected or retried HTTP call")
			}
			if pipe[0] >= 0 {
				var b [1]byte
				n, err := unix.Read(pipe[0], b[:])
				if n != 0 || err != nil {
					t.Fatal("received descriptor leaked")
				}
			}
		})
	}
}

func TestRegistryBridgeControlFreeEOF(t *testing.T) {
	transport, _, _, _, _, count := registryHTTPFixture(t, "ok")
	pair := registrySocketPair(t)
	unix.Close(pair[0])
	if err := ServeRegistryBridge(context.Background(), pair[1], registryPeer(), transport, &registryBridgeAuthorityFixture{}); err != nil {
		t.Fatal("clean EOF denied")
	}
	if count.Load() != 0 || !transport.retired.Load() {
		t.Fatal("EOF contacted provider or retained transport")
	}
}
func TestRegistryBridgeCancellationClosesIdleChannel(t *testing.T) {
	transport, _, _, _, _, _ := registryHTTPFixture(t, "ok")
	pair := registrySocketPair(t)
	defer unix.Close(pair[0])
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeRegistryBridge(ctx, pair[1], registryPeer(), transport, &registryBridgeAuthorityFixture{})
	}()
	cancel()
	select {
	case err := <-done:
		if err != ErrDenied {
			t.Fatal("canceled bridge accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle bridge did not close")
	}
}
func TestRegistryNativeCIPCAndTransport(t *testing.T) {
	binary := os.Getenv("IMORTAL_REGISTRY_IPC_FIXTURE")
	if binary == "" {
		t.Skip("explicit disposable native C IPC fixture required")
	}
	absolute, err := filepath.Abs(binary)
	if err != nil || absolute != binary || filepath.Dir(binary) == "/tmp" {
		t.Fatal("private fixture required")
	}
	for _, mode := range []int{0, 1, 2, 3, 4, 5} {
		t.Run(strconv.Itoa(mode), func(t *testing.T) {
			transport, _, _, _, _, count := registryHTTPFixture(t, "ok")
			pair := registrySocketPair(t)
			childFile := os.NewFile(uintptr(pair[0]), "native-test-endpoint")
			defer childFile.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary, "3", strconv.Itoa(os.Getpid()), strconv.Itoa(os.Getpid()), strconv.Itoa(mode))
			command.ExtraFiles = []*os.File{childFile}
			command.Stdin = bytes.NewReader(registryRequestFixture())
			var output bytes.Buffer
			command.Stdout = &output
			command.Stderr = &output
			if command.Start() != nil {
				unix.Close(pair[1])
				t.Fatal("native fixture start failed")
			}
			childFile.Close()
			var serveError error
			if mode < 3 {
				peer := registryPeer()
				peer.ActorPID = int32(command.Process.Pid)
				serveError = ServeRegistryBridge(ctx, pair[1], peer, transport, &registryBridgeAuthorityFixture{})
			} else {
				request := make([]byte, 2064)
				_, _, _, _, receiveError := unix.Recvmsg(pair[1], request, make([]byte, 256), 0)
				if receiveError != nil {
					t.Fatal(receiveError)
				}
				response := registryFrame([]byte("{}"))
				var rights []byte
				pipe := [2]int{-1, -1}
				if mode == 3 {
					if unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC) != nil {
						t.Fatal("pipe failed")
					}
					defer unix.Close(pipe[0])
					rights = unix.UnixRights(pipe[1])
				}
				if mode == 4 {
					response = registryFrame(bytes.Repeat([]byte("x"), 1100))
				}
				if mode == 5 {
					response[0] ^= 1
				}
				_, err := unix.SendmsgN(pair[1], response, rights, nil, unix.MSG_NOSIGNAL)
				if mode == 3 {
					unix.Close(pipe[1])
				}
				unix.Close(pair[1])
				if err != nil {
					t.Fatal(err)
				}
				if command.Wait() != nil || output.Len() != 0 {
					t.Fatal("native rejection fixture failed")
				}
				if mode == 3 {
					var b [1]byte
					n, err := unix.Read(pipe[0], b[:])
					if n != 0 || err != nil {
						t.Fatal("native side descriptor leaked")
					}
				}
				return
			}
			if command.Wait() != nil || output.Len() != 0 || serveError != nil {
				t.Fatalf("native bridge failed: %v", serveError)
			}
			expected := int32(1)
			if mode == 2 {
				expected = 0
			}
			if count.Load() != expected {
				t.Fatal("native call retried or missing")
			}
		})
	}
}
