//go:build linux && !android

package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWorkerLauncherChild(t *testing.T) {
	mode := os.Getenv("IMORTAL_LAUNCHER_TEST_CHILD")
	if mode == "" {
		return
	}
	barrier, image := os.NewFile(4, "public-barrier"), os.NewFile(5, "public-pinned-image")
	raw, e := hex.DecodeString(os.Getenv("IMORTAL_LAUNCHER_EXPECTED_SHA256"))
	if e != nil || len(raw) != 32 {
		os.Exit(40)
	}
	var expected [32]byte
	copy(expected[:], raw)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if mode == "no-eof" {
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
	}
	var caller context.Context = ctx
	if mode == "canceled" {
		cancel()
	} else if mode == "no-deadline" {
		caller = context.Background()
	} else if mode == "zero-hash" {
		expected = [32]byte{}
	} else if mode == "wrong-hash" {
		expected[0] ^= 1
	} else if mode == "closed-image" {
		_ = image.Close()
	}
	metadata, err := ConsumeNativeWorkerBootstrap(caller, barrier, image, 3, bootstrapFixtureScope(), expected)
	if barrier.Fd() != ^uintptr(0) || image.Fd() != ^uintptr(0) {
		os.Exit(41)
	}
	if kind, e := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE); e != nil || kind != unix.SOCK_SEQPACKET {
		os.Exit(42)
	}
	passed := mode == "accept" && err == nil && metadata.WorkerPID == int32(os.Getpid())
	passed = passed || mode != "accept" && err == ErrDenied && metadata == (NativeWorkerBootstrap{})
	if !passed {
		os.Exit(43)
	}
	// A zero exit alone could mean a stale external helper ran no tests. Require
	// this exact public acknowledgement, never raw bootstrap or provider errors.
	fmt.Fprintln(os.Stdout, "IMORTAL_LAUNCHER_CASE_PASSED")
	os.Exit(0)
}

func TestNativeWorkerLauncherLifecycle(t *testing.T) {
	root := os.Getenv("IMORTAL_ROOT_OWNED_LAUNCHER_FIXTURE")
	if root == "" {
		t.Skip("explicit private root-owned software launcher fixture required")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || os.Geteuid() == 0 {
		t.Fatal("private non-root software fixture required")
	}
	info, e := os.Lstat(root)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("private fixture directory required")
	}
	cases := []string{"accept", "wrong-hash", "zero-hash", "wrong-inode", "user-owned", "writable", "hardlink", "closed-image", "pipe-image", "bad-barrier", "no-eof", "canceled", "no-deadline"}
	for _, mode := range cases {
		t.Run(mode, func(t *testing.T) {
			executable := filepath.Join(root, "launcher-test")
			if mode == "writable" || mode == "hardlink" || mode == "user-owned" {
				executable = filepath.Join(root, mode)
			}
			imagePath := executable
			if mode == "wrong-inode" {
				imagePath = "/usr/bin/true"
			}
			raw, e := os.ReadFile(imagePath)
			if e != nil {
				t.Fatal("public fixture image unavailable")
			}
			digest := sha256.Sum256(raw)
			image, e := os.Open(imagePath)
			if e != nil {
				t.Fatal("fixture image open failed")
			}
			defer image.Close()
			if mode == "pipe-image" {
				_ = image.Close()
				var unused *os.File
				image, unused, e = os.Pipe()
				if e != nil {
					t.Fatal("fixture image pipe unavailable")
				}
				defer image.Close()
				defer unused.Close()
			}
			pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if e != nil {
				t.Fatal("fixture private channel unavailable")
			}
			defer unix.Close(pair[0])
			channel := os.NewFile(uintptr(pair[1]), "private-test-endpoint")
			defer channel.Close()
			reader, writer, e := os.Pipe()
			if e != nil {
				t.Fatal("fixture barrier unavailable")
			}
			defer reader.Close()
			defer writer.Close()
			watchdog, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			cmd := exec.CommandContext(watchdog, executable, "-test.run=^TestWorkerLauncherChild$")
			cmd.ExtraFiles = []*os.File{channel, reader, image}
			cmd.Env = []string{"IMORTAL_LAUNCHER_TEST_CHILD=" + mode, "IMORTAL_LAUNCHER_EXPECTED_SHA256=" + hex.EncodeToString(digest[:])}
			var output bytes.Buffer
			cmd.Stdout = &output
			if cmd.Start() != nil {
				t.Fatal("software fixture process failed to start")
			}
			defer cmd.Process.Kill()
			_ = channel.Close()
			_ = reader.Close()
			_ = image.Close()
			scope := bootstrapFixtureScope()
			if mode == "bad-barrier" {
				scope.Grant[0] ^= 1
			}
			body := NativeWorkerBootstrap{Protocol: "imortal-native-worker-bootstrap-v1", NativePID: int32(os.Getpid()), NativeUID: uint32(os.Geteuid()), WorkerPID: int32(cmd.Process.Pid), WorkerUID: uint32(os.Geteuid()), CreatorPID: int32(os.Getpid()), CreatorUID: uint32(os.Geteuid()), GrantRef: hex.EncodeToString(scope.Grant[:]), InfoDigest: hex.EncodeToString(scope.InfoDigest[:])}
			wire, e := json.Marshal(body)
			if e != nil {
				t.Fatal("fixture metadata failed")
			}
			if mode != "canceled" && mode != "no-deadline" {
				if _, e = writer.Write(wire); e != nil {
					t.Fatal("fixture barrier write failed")
				}
			}
			if mode != "no-eof" {
				_ = writer.Close()
			}
			if cmd.Wait() != nil || output.String() != "IMORTAL_LAUNCHER_CASE_PASSED\n" {
				t.Fatal("launcher binding/ownership acceptance did not match expected result")
			}
		})
	}
}
