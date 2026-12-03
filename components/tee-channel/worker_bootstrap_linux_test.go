//go:build linux && !android

package teechannel

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func bootstrapFixtureScope() NativeHandoffScope {
	return NativeHandoffScope{Grant: [32]byte{1}, InfoDigest: [32]byte{2}}
}

func TestWorkerBootstrapChild(t *testing.T) {
	mode := os.Getenv("IMORTAL_BOOTSTRAP_TEST_CHILD")
	if mode == "" {
		return
	}
	r := os.NewFile(4, "public-test-bootstrap")
	raw, err := io.ReadAll(io.LimitReader(r, 2049))
	_ = r.Close()
	if err != nil {
		os.Exit(20)
	}
	fd := 3
	if mode == "different-peer" {
		pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if e != nil {
			os.Exit(20)
		}
		defer unix.Close(pair[0])
		defer unix.Close(pair[1])
		fd = pair[0] // Kernel peer PID is this child, not its supervisor.
	}
	scope := bootstrapFixtureScope()
	if mode == "zero-scope" {
		scope.Grant = [32]byte{}
	}
	body, err := ValidateNativeWorkerBootstrap(raw, fd, scope)
	if mode == "accept" {
		if err == nil && body.WorkerPID == int32(os.Getpid()) {
			os.Exit(0)
		}
	} else if err == ErrDenied && body == (NativeWorkerBootstrap{}) {
		os.Exit(0)
	}
	os.Exit(21)
}

func TestNativeWorkerBootstrapProcessBinding(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("non-root process acceptance required")
	}
	cases := []string{"accept", "protocol", "grant", "digest", "worker-pid", "worker-uid", "parent", "creator",
		"unknown", "missing", "duplicate", "escaped-duplicate", "trailing", "oversize", "float-pid", "different-peer", "stream", "zero-scope"}
	for _, mode := range cases {
		t.Run(mode, func(t *testing.T) {
			kind := unix.SOCK_SEQPACKET
			if mode == "stream" {
				kind = unix.SOCK_STREAM
			}
			pair, e := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
			if e != nil {
				t.Fatal("fixture socketpair unavailable")
			}
			defer unix.Close(pair[0])
			child := os.NewFile(uintptr(pair[1]), "test-worker-private-channel")
			defer child.Close()
			reader, writer, e := os.Pipe()
			if e != nil {
				t.Fatal("fixture pipe unavailable")
			}
			defer reader.Close()
			defer writer.Close()
			executable, e := os.Executable()
			if e != nil {
				t.Fatal("fixture executable unavailable")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestWorkerBootstrapChild$")
			cmd.ExtraFiles = []*os.File{child, reader}
			cmd.Env = []string{"IMORTAL_BOOTSTRAP_TEST_CHILD=" + mode}
			if cmd.Start() != nil {
				t.Fatal("fixture child did not start")
			}
			defer cmd.Process.Kill()
			_ = child.Close()
			_ = reader.Close()
			scope := bootstrapFixtureScope()
			body := map[string]any{"protocol": "imortal-native-worker-bootstrap-v1", "native_pid": os.Getpid(),
				"native_uid": os.Geteuid(), "worker_pid": cmd.Process.Pid, "worker_uid": os.Geteuid(),
				"creator_pid": os.Getpid(), "creator_uid": os.Geteuid(),
				"grant_ref": hex.EncodeToString(scope.Grant[:]), "info_digest": hex.EncodeToString(scope.InfoDigest[:])}
			switch mode {
			case "protocol":
				body["protocol"] = "unapproved"
			case "grant":
				body["grant_ref"] = strings.Repeat("0", 64)
			case "digest":
				body["info_digest"] = strings.Repeat("0", 64)
			case "worker-pid":
				body["worker_pid"] = cmd.Process.Pid + 1
			case "worker-uid":
				body["worker_uid"] = os.Geteuid() + 1
			case "parent":
				body["native_pid"] = os.Getpid() + 1
			case "creator":
				body["creator_pid"] = os.Getpid() + 1
			case "unknown":
				body["extra"] = true
			case "missing":
				delete(body, "creator_uid")
			case "float-pid":
				body["worker_pid"] = float64(cmd.Process.Pid) + 0.5
			}
			raw, e := json.Marshal(body)
			if e != nil {
				t.Fatal("fixture marshal failed")
			}
			switch mode {
			case "duplicate":
				raw = append([]byte(`{"protocol":"imortal-native-worker-bootstrap-v1",`), raw[1:]...)
			case "escaped-duplicate":
				raw = append([]byte(`{"proto\u0063ol":"imortal-native-worker-bootstrap-v1",`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte(` {}`)...)
			case "oversize":
				raw = append(raw, []byte(strings.Repeat(" ", 2049))...)
			}
			_, e = writer.Write(raw)
			_ = writer.Close()
			if e != nil || cmd.Wait() != nil {
				t.Fatal("bootstrap result did not match expected acceptance/denial")
			}
		})
	}
}
