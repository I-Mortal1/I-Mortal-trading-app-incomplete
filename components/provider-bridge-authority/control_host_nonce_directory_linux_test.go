//go:build linux && !android

package bridgeauthority

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func nonceDiskDir(t *testing.T) string {
	t.Helper()
	dir, e := os.MkdirTemp("/var/tmp", "imortal-nonce-disk-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := os.RemoveAll(dir); e != nil {
			t.Error(e)
		}
	})
	return dir
}
func nonceContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Second)
}

func TestControlHostDirectoryGateAndMemoryFilesystem(t *testing.T) {
	dir := nonceDiskDir(t)
	b, e := NewControlHostDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	p, c, r := exactPolicyFixture(t)
	ctx, cancel := nonceContext()
	defer cancel()
	g, _ := NewControlHostReplayGate(p, [32]byte{1}, b)
	if g.CheckAndBurn(ctx, c[:], r[:]) != nil {
		t.Fatal("gate burn")
	}
	g2, _ := NewControlHostReplayGate(p, [32]byte{1}, b)
	if g2.CheckAndBurn(ctx, c[:], r[:]) == nil {
		t.Fatal("gate replay")
	}
	memory, e := os.MkdirTemp("/dev/shm", "imortal-nonce-deny-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(memory)
	if store, e := NewControlHostDirectoryBurner(memory); store != nil || e == nil {
		t.Fatal("memory filesystem accepted")
	}
}
func TestControlHostDirectoryProcessRestart(t *testing.T) {
	if dir := os.Getenv("IMORTAL_NONCE_TEST_DIRECTORY"); dir != "" {
		b, e := NewControlHostDirectoryBurner(dir)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		ctx, c := nonceContext()
		defer c()
		if b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) != nil {
			t.Fatal("helper burn")
		}
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
		return
	}
	dir := nonceDiskDir(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestControlHostDirectoryProcessRestart$")
	cmd.Env = append(os.Environ(), "IMORTAL_NONCE_TEST_DIRECTORY="+dir)
	output, e := cmd.CombinedOutput()
	exit, ok := e.(*exec.ExitError)
	if !ok {
		t.Fatalf("expected killed helper: %v %s", e, output)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected helper exit: %v %s", e, output)
	}
	b, e := NewControlHostDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	ctx, c := nonceContext()
	defer c()
	if b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("restart forgot burn")
	}
	data, e := os.ReadFile(filepath.Join(dir, hex.EncodeToString(append([]byte{1}, make([]byte, 31)...))))
	if e != nil || len(data) != 104 || string(data[:8]) != "IMNB0001" {
		t.Fatal("record")
	}
}
func TestControlHostDirectoryConcurrentAndPartial(t *testing.T) {
	dir := nonceDiskDir(t)
	ctx, c := nonceContext()
	defer c()
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, e := NewControlHostDirectoryBurner(dir)
			if e != nil {
				t.Error(e)
				return
			}
			defer b.Close()
			if b.BurnControlHostNonce(ctx, [32]byte{3}, [32]byte{4}) == nil {
				mu.Lock()
				success++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if success != 1 {
		t.Fatalf("success %d", success)
	}
	key := [32]byte{5}
	if e := os.WriteFile(filepath.Join(dir, hex.EncodeToString(key[:])), nil, 0600); e != nil {
		t.Fatal(e)
	}
	b, e := NewControlHostDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if b.BurnControlHostNonce(ctx, key, [32]byte{6}) == nil {
		t.Fatal("partial reused")
	}
}
func TestControlHostDirectoryRejectsUnsafeSetup(t *testing.T) {
	dir := nonceDiskDir(t)
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if b, e := NewControlHostDirectoryBurner(dir); b != nil || e == nil {
		t.Fatal("public directory")
	}
	os.Chmod(dir, 0700)
	link := dir + "-link"
	if e := os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(link)
	if b, e := NewControlHostDirectoryBurner(link); b != nil || e == nil {
		t.Fatal("symlink")
	}
	if b, e := NewControlHostDirectoryBurner("relative"); b != nil || e == nil {
		t.Fatal("relative")
	}
	b, e := NewControlHostDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	ctx, c := nonceContext()
	defer c()
	var zero ControlHostDirectoryBurner
	if zero.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("zero object")
	}
	if b.BurnControlHostNonce(ctx, [32]byte{}, [32]byte{2}) == nil || b.BurnControlHostNonce(nil, [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("invalid")
	}
	if b.Close() != nil || b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil || b.Close() == nil {
		t.Fatal("closed")
	}
}
