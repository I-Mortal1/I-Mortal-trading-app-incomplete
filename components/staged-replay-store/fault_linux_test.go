//go:build linux && !android

package stagedreplay

import (
	"context"
	"crypto/sha256"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"
)

// Test child only: kernel rejects fsync selectively. No hooks/callbacks or
// injectable syscall ports are added to production storage.
func denyNonceSync(t *testing.T, dirfd int, mode string) {
	t.Helper()
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(unix.SYS_FSYNC), Jf: 3},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(dirfd), Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EIO)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	if mode == "file" {
		filter[3].Jt = 1
		filter[3].Jf = 0
	}
	if mode == "all" {
		filter[3].Jt = 0
		filter[3].Jf = 0
	}
	if e := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); e != nil {
		t.Fatal(e)
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	result, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	if e != 0 || result != 0 {
		t.Fatalf("seccomp %d %v", result, e)
	}
}
func TestControlHostDirectoryKernelSyncFailures(t *testing.T) {
	if mode := os.Getenv("IMORTAL_NONCE_SYNC_FAULT"); mode != "" {
		dir := os.Getenv("IMORTAL_NONCE_SYNC_DIRECTORY")
		b, e := NewLocalDirectoryBurner(dir)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		denyNonceSync(t, b.fd, mode)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if b.Burn(ctx, [32]byte{1}, [32]byte{2}) == nil || !b.poisoned {
			t.Fatal("uncertain sync accepted")
		}
		entries, e := os.ReadDir(dir)
		if e != nil || len(entries) != 1 {
			t.Fatal("reservation missing")
		}
		if b.Burn(ctx, [32]byte{3}, [32]byte{4}) == nil {
			t.Fatal("poisoned store reused")
		}
		entries, e = os.ReadDir(dir)
		if e != nil || len(entries) != 1 {
			t.Fatal("poisoned store wrote")
		}
		data, e := os.ReadFile(filepath.Join(dir, entries[0].Name()))
		if e != nil || len(data) != 16 || string(data) != string(nonceFenceDirty[:]) {
			t.Fatal("partial reservation removed")
		}
		return
	}
	for _, mode := range []string{"file", "directory", "all"} {
		t.Run(mode, func(t *testing.T) {
			dir := nonceDiskDir(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestControlHostDirectoryKernelSyncFailures$")
			cmd.Env = append(os.Environ(), "IMORTAL_NONCE_SYNC_FAULT="+mode, "IMORTAL_NONCE_SYNC_DIRECTORY="+dir)
			if output, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("fault child %v %s", e, output)
			}
			reopened, e := NewLocalDirectoryBurner(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if reopened.Burn(ctx, [32]byte{9}, [32]byte{10}) == nil {
				t.Fatal("reopen bypassed quarantine")
			}
		})
	}
}

// Test-only kernel fault injection; no production syscall hooks or callbacks.
func TestSealedPreparationKernelFailures(t *testing.T) {
	calls := map[string]uintptr{"memfd": unix.SYS_MEMFD_CREATE, "write": unix.SYS_WRITE, "chmod": unix.SYS_FCHMOD, "open": unix.SYS_OPENAT, "pread": unix.SYS_PREAD64, "statfs": unix.SYS_FSTATFS}
	if mode := os.Getenv("IMORTAL_SEALED_KERNEL_FAULT"); mode != "" {
		call, ok := calls[mode]
		if !ok {
			t.Fatal("fault selector")
		}
		p := sealedPreparationFixture()
		raw, e := EncodeReplayBootstrap(p)
		if e != nil {
			t.Fatal(e)
		}
		expected := sha256.Sum256(raw[:])
		before, e := os.ReadDir("/proc/self/fd")
		if e != nil {
			t.Fatal(e)
		}
		filter := []unix.SockFilter{
			{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
			{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(call), Jf: 1},
			{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EIO)},
			{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		}
		if unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
			t.Fatal("no new privileges")
		}
		program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
		result, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
		if result != 0 || errno != 0 {
			t.Fatal("kernel filter")
		}
		fd, e := PrepareSealedReplayBootstrap(p, expected)
		if fd != -1 || e == nil {
			unix.Exit(91)
		}
		// openat is intentionally denied, so its /proc inventory cannot be read.
		if mode != "open" {
			after, e := os.ReadDir("/proc/self/fd")
			if e != nil || len(before) != len(after) {
				unix.Exit(92)
			}
		}
		// write is denied in one child, including Go's test output. Exit directly
		// only after checking denial/cleanup; no filter removal or fake pass log.
		unix.Exit(0)
	}
	for _, mode := range []string{"memfd", "write", "chmod", "open", "pread", "statfs"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSealedPreparationKernelFailures$")
			cmd.Env = append(os.Environ(), "IMORTAL_SEALED_KERNEL_FAULT="+mode)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("kernel fault child %v %s", e, out)
			}
		})
	}
}
