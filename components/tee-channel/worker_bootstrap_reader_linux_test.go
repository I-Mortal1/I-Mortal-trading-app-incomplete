//go:build linux && !android

package teechannel

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type bootstrapPanicContext struct{ context.Context }

func (bootstrapPanicContext) Err() error { panic("synthetic-private-provider-error") }

func TestWorkerBootstrapReaderChild(t *testing.T) {
	mode := os.Getenv("IMORTAL_BOOTSTRAP_READER_CHILD")
	if mode == "" {
		return
	}
	r := os.NewFile(4, "owned-public-bootstrap-barrier")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if mode == "idle" || mode == "no-eof" {
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
	}
	var caller context.Context = ctx
	switch mode {
	case "canceled":
		cancel()
	case "cancel-during-read":
		time.AfterFunc(30*time.Millisecond, cancel)
	case "no-deadline":
		caller = context.Background()
	case "nil-context":
		caller = nil
	case "long-deadline":
		long, stop := context.WithTimeout(context.Background(), 61*time.Second)
		defer stop()
		caller = long
	case "panic-context":
		caller = bootstrapPanicContext{ctx}
	case "closed":
		_ = r.Close()
	}
	started := time.Now()
	body, err := ReadNativeWorkerBootstrap(caller, r, 3, bootstrapFixtureScope())
	if time.Since(started) > time.Second {
		os.Exit(32)
	}
	if _, e := r.Stat(); !errors.Is(e, os.ErrClosed) {
		os.Exit(33)
	}
	if kind, e := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE); e != nil || kind != unix.SOCK_SEQPACKET {
		os.Exit(34) // Borrowed private channel must remain open.
	}
	if mode == "accept" || mode == "split" || mode == "limit-accept" {
		if err == nil && body.WorkerPID == int32(os.Getpid()) {
			os.Exit(0)
		}
	} else if err == ErrDenied && body == (NativeWorkerBootstrap{}) {
		os.Exit(0)
	}
	os.Exit(35)
}

func TestNativeWorkerBootstrapReaderLifecycle(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("non-root acceptance required")
	}
	cases := []string{"accept", "split", "limit-accept", "idle", "no-eof", "cancel-during-read", "canceled", "no-deadline", "nil-context", "long-deadline", "panic-context", "closed", "truncated", "trailing", "oversize", "regular-file", "named-fifo", "write-end"}
	for _, mode := range cases {
		t.Run(mode, func(t *testing.T) {
			pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if e != nil {
				t.Fatal("fixture socket unavailable")
			}
			defer unix.Close(pair[0])
			channel := os.NewFile(uintptr(pair[1]), "fixture-private-endpoint")
			defer channel.Close()
			reader, writer, e := os.Pipe()
			if e != nil {
				t.Fatal("fixture pipe unavailable")
			}
			defer reader.Close()
			defer writer.Close()
			barrier := reader
			if mode == "regular-file" {
				barrier, e = os.CreateTemp(t.TempDir(), "public-bootstrap-")
			} else if mode == "named-fifo" {
				path := filepath.Join(t.TempDir(), "named-fifo")
				if unix.Mkfifo(path, 0600) != nil {
					t.Fatal("fixture FIFO unavailable")
				}
				fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal("fixture FIFO open failed")
				}
				barrier = os.NewFile(uintptr(fd), "named-fixture-fifo")
			} else if mode == "write-end" {
				barrier = writer
			}
			if e != nil {
				t.Fatal("fixture file unavailable")
			}
			defer barrier.Close()
			executable, e := os.Executable()
			if e != nil {
				t.Fatal("fixture executable unavailable")
			}
			watchdog, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			cmd := exec.CommandContext(watchdog, executable, "-test.run=^TestWorkerBootstrapReaderChild$")
			cmd.Env = []string{"IMORTAL_BOOTSTRAP_READER_CHILD=" + mode}
			cmd.ExtraFiles = []*os.File{channel, barrier}
			if cmd.Start() != nil {
				t.Fatal("fixture child failed to start")
			}
			defer cmd.Process.Kill()
			_ = channel.Close()
			_ = barrier.Close()
			scope := bootstrapFixtureScope()
			body := NativeWorkerBootstrap{Protocol: "imortal-native-worker-bootstrap-v1", NativePID: int32(os.Getpid()), NativeUID: uint32(os.Geteuid()), WorkerPID: int32(cmd.Process.Pid), WorkerUID: uint32(os.Geteuid()), CreatorPID: int32(os.Getpid()), CreatorUID: uint32(os.Geteuid()), GrantRef: hex.EncodeToString(scope.Grant[:]), InfoDigest: hex.EncodeToString(scope.InfoDigest[:])}
			raw, e := json.Marshal(body)
			if e != nil {
				t.Fatal("fixture JSON failed")
			}
			if mode == "truncated" {
				raw = raw[:len(raw)/2]
			} else if mode == "limit-accept" {
				raw = append(raw, []byte(strings.Repeat(" ", 2048-len(raw)))...)
			} else if mode == "trailing" {
				raw = append(raw, []byte(` {}`)...)
			} else if mode == "oversize" {
				raw = append(raw, []byte(strings.Repeat(" ", 2049))...)
			}
			if mode == "accept" || mode == "limit-accept" || mode == "truncated" || mode == "trailing" || mode == "oversize" || mode == "no-eof" {
				if _, e := writer.Write(raw); e != nil {
					t.Fatal("fixture write failed")
				}
			} else if mode == "split" {
				for _, part := range [][]byte{raw[:7], raw[7:30], raw[30:]} {
					if _, e := writer.Write(part); e != nil {
						t.Fatal("split fixture write failed")
					}
					time.Sleep(time.Millisecond)
				}
			}
			if mode != "no-eof" && mode != "idle" && mode != "cancel-during-read" {
				_ = writer.Close()
			}
			if cmd.Wait() != nil {
				t.Fatal("reader acceptance, bounded denial or descriptor ownership failed")
			}
		})
	}
}
