//go:build linux && !android

package bridgeauthority

import (
	"context"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestControlHostNonceFenceInterruptedProcess(t *testing.T) {
	if dir := os.Getenv("IMORTAL_NONCE_DIRTY_TEST"); dir != "" {
		b, e := NewControlHostDirectoryBurner(dir)
		if e != nil {
			t.Fatal(e)
		}
		if unix.Flock(b.fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
			t.Fatal("lock")
		}
		if _, e := b.beginNonceFence(); e != nil {
			t.Fatal(e)
		}
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
		return
	}
	dir := nonceDiskDir(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestControlHostNonceFenceInterruptedProcess$")
	cmd.Env = append(os.Environ(), "IMORTAL_NONCE_DIRTY_TEST="+dir)
	output, e := cmd.CombinedOutput()
	exit, ok := e.(*exec.ExitError)
	if !ok {
		t.Fatalf("helper %v %s", e, output)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("helper not killed")
	}
	b, e := NewControlHostDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("interruption forgot quarantine")
	}
}
func TestControlHostNonceFenceTornAndLockContention(t *testing.T) {
	for _, state := range [][]byte{nil, []byte("torn"), nonceFenceDirty[:], append(nonceFenceClean[:], 0)} {
		dir := nonceDiskDir(t)
		if e := os.WriteFile(filepath.Join(dir, ".nonce-state"), state, 0600); e != nil {
			t.Fatal(e)
		}
		b, e := NewControlHostDirectoryBurner(dir)
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil {
			t.Fatal("unknown state accepted")
		}
		cancel()
		b.Close()
	}
	dir := nonceDiskDir(t)
	a, e := NewControlHostDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := NewControlHostDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if unix.Flock(a.fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		t.Fatal("lock")
	}
	defer unix.Flock(a.fd, unix.LOCK_UN)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("contention allowed")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("contended writer modified storage")
	}
}
