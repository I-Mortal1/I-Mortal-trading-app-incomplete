//go:build linux && !android

package teechannel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

type providerBridgeAuthorityFixture struct {
	calls           atomic.Int32
	denyAt, panicAt int32
	after           func()
	digest          [32]byte
}

func (a *providerBridgeAuthorityFixture) AuthorizeProviderBridge(_ context.Context, _ Binding, _ RegistryBridgePeer, role uint32, digest [32]byte) error {
	n := a.calls.Add(1)
	if role != 1 || digest != a.digest {
		return ErrDenied
	}
	if a.after != nil {
		a.after()
	}
	if n == a.panicAt {
		panic("SENSITIVE_TEST_SENTINEL")
	}
	if n == a.denyAt {
		return ErrDenied
	}
	return nil
}
func TestProviderNativeBridge(t *testing.T) {
	fixture := os.Getenv("IMORTAL_PROVIDER_BRIDGE_FIXTURE")
	if fixture == "" {
		t.Skip("explicit compiled C sender fixture required")
	}
	for _, mode := range []string{"ok", "two", "wrong-actor", "wrong-creator", "wrong-uid", "wrong-creator-uid", "self-actor", "nil-authority", "rights", "empty", "empty-rights", "empty-many-rights", "oversize", "closed", "passcred-off", "inheritable", "deny-before", "deny-after", "panic-before", "passcred-after"} {
		t.Run(mode, func(t *testing.T) {
			p, packet, count := providerFixture(t, "ok")
			before := lenMustFDs(t)
			pair := registrySocketPair(t)
			sender := os.NewFile(uintptr(pair[0]), "native-provider-sender")
			cmd := exec.Command(fixture, mode)
			cmd.Stdin = bytes.NewReader(packet)
			cmd.ExtraFiles = []*os.File{sender}
			if e := cmd.Start(); e != nil {
				sender.Close()
				unix.Close(pair[1])
				t.Fatal(e)
			}
			sender.Close()
			peer := registryPeer()
			peer.ActorPID = int32(cmd.Process.Pid)
			if mode == "wrong-actor" {
				peer.ActorPID++
			}
			if mode == "wrong-creator" {
				peer.CreatorPID++
			}
			if mode == "wrong-uid" {
				peer.ActorUID++
			}
			if mode == "wrong-creator-uid" {
				peer.CreatorUID++
			}
			if mode == "self-actor" {
				peer.ActorPID = int32(os.Getpid())
			}
			if mode == "passcred-off" {
				_ = unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_PASSCRED, 0)
			}
			if mode == "inheritable" {
				_, _ = unix.FcntlInt(uintptr(pair[1]), unix.F_SETFD, 0)
			}
			authority := &providerBridgeAuthorityFixture{digest: sha256.Sum256(packet)}
			if mode == "deny-before" {
				authority.denyAt = 1
			}
			if mode == "deny-after" {
				authority.denyAt = 2
			}
			if mode == "panic-before" {
				authority.panicAt = 1
			}
			if mode == "passcred-after" {
				authority.after = func() { _ = unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_PASSCRED, 0) }
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var approval ProviderBridgeAuthority = authority
			if mode == "nil-authority" {
				approval = nil
			}
			e := ServeProviderAdmissionBridge(ctx, pair[1], peer, p, approval)
			if mode == "ok" || mode == "two" {
				if e != nil || count.Load() != 1 || authority.calls.Load() != 2 {
					t.Fatalf("native bridge failed: %v count %d", e, count.Load())
				}
			} else if e != ErrDenied {
				t.Fatal("native failure was accepted")
			}
			if mode != "ok" && mode != "two" && mode != "deny-after" && count.Load() != 0 {
				t.Fatal("invalid native frame reached remote authority")
			}
			if e := cmd.Wait(); e != nil {
				t.Fatalf("C sender/receipt fixture failed: %v", e)
			}
			limit := time.Now().Add(time.Second)
			for lenMustFDs(t) > before && time.Now().Before(limit) {
				time.Sleep(time.Millisecond)
			}
			if lenMustFDs(t) > before {
				t.Fatal("received descriptors leaked")
			}
			if _, e := unix.FcntlInt(uintptr(pair[1]), unix.F_GETFD, 0); e == nil {
				t.Fatal("owned descriptor survived bridge")
			}
			if output, e := p.Exchange(context.Background(), packet); e != ErrDenied || output != nil {
				t.Fatal("bridge-owned transport was reused")
			}
		})
	}
}

func TestProviderBridgeOwnershipDeniesDirectExchange(t *testing.T) {
	fixture := os.Getenv("IMORTAL_PROVIDER_BRIDGE_FIXTURE")
	if fixture == "" {
		t.Skip("explicit compiled C sender fixture required")
	}
	p, packet, count := providerFixture(t, "ok")
	pair := registrySocketPair(t)
	sender := os.NewFile(uintptr(pair[0]), "native-provider-sender")
	cmd := exec.Command(fixture, "ok")
	cmd.Stdin = bytes.NewReader(packet)
	cmd.ExtraFiles = []*os.File{sender}
	if e := cmd.Start(); e != nil {
		sender.Close()
		unix.Close(pair[1])
		t.Fatal(e)
	}
	sender.Close()
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	peer := registryPeer()
	peer.ActorPID = int32(cmd.Process.Pid)
	entered, release := make(chan struct{}), make(chan struct{})
	approval := &providerBridgeAuthorityFixture{digest: sha256.Sum256(packet)}
	approval.after = func() {
		if approval.calls.Load() == 1 {
			close(entered)
			<-release
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ServeProviderAdmissionBridge(ctx, pair[1], peer, p, approval) }()
	select {
	case <-entered:
	case e := <-done:
		t.Fatalf("bridge failed before approval: %v", e)
	case <-time.After(time.Second):
		t.Fatal("bridge did not enter approval")
	}
	if output, e := p.Exchange(context.Background(), packet); e != ErrDenied || output != nil || count.Load() != 0 {
		close(release)
		t.Fatal("direct exchange bypassed bridge ownership")
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if e := cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	waited = true
}
func lenMustFDs(t *testing.T) int {
	t.Helper()
	entries, e := os.ReadDir("/proc/self/fd")
	if e != nil {
		t.Fatal(e)
	}
	return len(entries)
}

type providerAuthorityFunc func(context.Context, Binding, RegistryBridgePeer, uint32, [32]byte) error

func (f providerAuthorityFunc) AuthorizeProviderBridge(c context.Context, b Binding, p RegistryBridgePeer, r uint32, d [32]byte) error {
	return f(c, b, p, r, d)
}
func TestProviderBridgeApprovalBounds(t *testing.T) {
	peer := registryPeer()
	digest := [32]byte{1}
	binding := Binding{}
	t.Run("stalled-slot-retained-until-exit", func(t *testing.T) {
		entered, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
		authority := providerAuthorityFunc(func(context.Context, Binding, RegistryBridgePeer, uint32, [32]byte) error {
			close(entered)
			<-release
			close(exited)
			return nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- approveProviderBridge(ctx, authority, binding, peer, 1, digest) }()
		<-entered
		if <-result != ErrDenied || len(providerBridgeApprovalSlots) != 1 {
			t.Fatal("stalled approval escaped capacity/deadline")
		}
		close(release)
		<-exited
		limit := time.Now().Add(time.Second)
		for len(providerBridgeApprovalSlots) != 0 && time.Now().Before(limit) {
			time.Sleep(time.Millisecond)
		}
		if len(providerBridgeApprovalSlots) != 0 {
			t.Fatal("exited callback retained slot")
		}
	})
	t.Run("overflow-without-callback", func(t *testing.T) {
		for i := 0; i < 32; i++ {
			providerBridgeApprovalSlots <- struct{}{}
		}
		defer func() {
			for i := 0; i < 32; i++ {
				<-providerBridgeApprovalSlots
			}
		}()
		var calls atomic.Int32
		a := providerAuthorityFunc(func(context.Context, Binding, RegistryBridgePeer, uint32, [32]byte) error { calls.Add(1); return nil })
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if approveProviderBridge(ctx, a, binding, peer, 1, digest) != ErrDenied || calls.Load() != 0 {
			t.Fatal("approval overflow called authority")
		}
	})
}
