//go:build linux && !android

package teechannel

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blockingRegistryApproval struct {
	calls                      atomic.Int32
	blockAt                    int32
	entered, release, finished chan struct{}
	once                       sync.Once
}

func (a *blockingRegistryApproval) AuthorizeRegistryBridge(context.Context, Binding, RegistryBridgePeer, [32]byte) error {
	if a.calls.Add(1) == a.blockAt {
		close(a.entered)
		<-a.release
		close(a.finished)
	}
	return nil // Deliberately ignores cancellation; late success must be unusable.
}
func (a *blockingRegistryApproval) unblock() { a.once.Do(func() { close(a.release) }) }
func newBlockingRegistryApproval(at int32) *blockingRegistryApproval {
	return &blockingRegistryApproval{blockAt: at, entered: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
}

func TestRegistryBridgeApprovalCancellationAndDeadline(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline"} {
		for phase := int32(1); phase <= 3; phase++ {
			t.Run(fmt.Sprintf("%s-%d", mode, phase), func(t *testing.T) {
				transport, _, _, _, _, count := registryHTTPFixture(t, "ok")
				pair := registrySocketPair(t)
				defer unix.Close(pair[0])
				var ctx context.Context
				var cancel context.CancelFunc
				if mode == "deadline" {
					ctx, cancel = context.WithTimeout(context.Background(), 750*time.Millisecond)
				} else {
					ctx, cancel = context.WithCancel(context.Background())
				}
				defer cancel()
				authority := newBlockingRegistryApproval(phase)
				defer authority.unblock()
				done := make(chan error, 1)
				go func() { done <- ServeRegistryBridge(ctx, pair[1], registryPeer(), transport, authority) }()
				if _, e := unix.SendmsgN(pair[0], registryFrame(registryRequestFixture()), nil, nil, unix.MSG_NOSIGNAL); e != nil {
					t.Fatal("fixture send failed")
				}
				select {
				case <-authority.entered:
				case <-time.After(2 * time.Second):
					t.Fatal("approval phase not reached")
				}
				if mode == "cancel" {
					cancel()
				} else {
					<-ctx.Done()
				}
				returned := false
				select {
				case err := <-done:
					returned = true
					if err != ErrDenied {
						t.Error("stalled approval accepted")
					}
				case <-time.After(350 * time.Millisecond):
					t.Error("bridge remained blocked after cancellation/deadline")
				}
				authority.unblock()
				select {
				case <-authority.finished:
				case <-time.After(time.Second):
					t.Fatal("fixture callback not released")
				}
				if !returned {
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Fatal("bridge did not retire")
					}
				}
				if !transport.retired.Load() {
					t.Fatal("transport not retired")
				}
				expected := int32(0)
				if phase == 3 {
					expected = 1
				}
				if count.Load() != expected {
					t.Fatal("late approval triggered or retried provider call")
				}
				response := make([]byte, 1040)
				n, _, _, _, _ := unix.Recvmsg(pair[0], response, make([]byte, 256), 0)
				if n > 0 {
					t.Fatal("late approval forwarded a response")
				}
			})
		}
	}
}
func TestRegistryBridgeRetiredTransportDoesNotReapprove(t *testing.T) {
	transport, _, _, _, _, _ := registryHTTPFixture(t, "ok")
	first := registrySocketPair(t)
	unix.Close(first[0])
	if ServeRegistryBridge(context.Background(), first[1], registryPeer(), transport, &registryBridgeAuthorityFixture{}) != nil {
		t.Fatal("clean fixture EOF failed")
	}
	second := registrySocketPair(t)
	unix.Close(second[0])
	authority := &registryBridgeAuthorityFixture{}
	if ServeRegistryBridge(context.Background(), second[1], registryPeer(), transport, authority) != ErrDenied || authority.calls.Load() != 0 {
		t.Fatal("retired transport reentered authority")
	}
}
func TestRegistryBridgeSingleOwnerBeforeApproval(t *testing.T) {
	transport, _, _, _, _, _ := registryHTTPFixture(t, "ok")
	first := registrySocketPair(t)
	defer unix.Close(first[0])
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	blocked := newBlockingRegistryApproval(1)
	defer blocked.unblock()
	done := make(chan error, 1)
	go func() { done <- ServeRegistryBridge(ctx, first[1], registryPeer(), transport, blocked) }()
	select {
	case <-blocked.entered:
	case <-time.After(time.Second):
		t.Fatal("fixture approval not reached")
	}
	second := registrySocketPair(t)
	unix.Close(second[0])
	authority := &registryBridgeAuthorityFixture{}
	err := ServeRegistryBridge(context.Background(), second[1], registryPeer(), transport, authority)
	if err != ErrDenied || authority.calls.Load() != 0 {
		t.Error("second bridge acquired the same transport")
	}
	cancel()
	blocked.unblock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("first bridge not retired")
	}
}

func TestRegistryApprovalContextPolicy(t *testing.T) {
	for _, mode := range []string{"nil-context", "nil-authority", "unbounded", "expired", "too-long", "panic"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			fixture := &registryBridgeAuthorityFixture{}
			var authority RegistryBridgeAuthority = fixture
			var input context.Context = ctx
			switch mode {
			case "nil-context":
				input = nil
			case "nil-authority":
				authority = nil
			case "unbounded":
				input = context.Background()
			case "expired":
				cancel()
			case "too-long":
				long, stop := context.WithTimeout(context.Background(), time.Minute)
				defer stop()
				input = long
			case "panic":
				fixture.panicAt = 1
			}
			if approveRegistryBridge(input, authority, Binding{}, RegistryBridgePeer{}, [32]byte{}) != ErrDenied {
				t.Fatal("invalid approval context accepted")
			}
			expected := int32(0)
			if mode == "panic" {
				expected = 1
			}
			if fixture.calls.Load() != expected {
				t.Fatal("invalid context reached authority")
			}
		})
	}
}

// A caller timing out must not replenish capacity while its authority still
// runs. Distinct transports share the process-wide bound.
func TestRegistryApprovalStalledCapacity(t *testing.T) {
	waitEmpty := func() {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for len(registryApprovalSlots) != 0 {
			if time.Now().After(deadline) {
				t.Fatal("approval slots not released")
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitEmpty()
	authorities := make([]*blockingRegistryApproval, registryApprovalCapacity)
	cancels := make([]context.CancelFunc, registryApprovalCapacity)
	results := make(chan error, registryApprovalCapacity)
	defer func() {
		for i, a := range authorities {
			if cancels[i] != nil {
				cancels[i]()
			}
			if a != nil {
				a.unblock()
			}
		}
		waitEmpty()
	}()
	for i := range authorities {
		a := newBlockingRegistryApproval(1)
		authorities[i] = a
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cancels[i] = cancel
		go func() { results <- approveRegistryBridge(ctx, a, Binding{}, RegistryBridgePeer{}, [32]byte{}) }()
		select {
		case <-a.entered:
		case <-time.After(time.Second):
			t.Fatal("capacity fixture did not enter")
		}
		cancel()
		select {
		case err := <-results:
			if err != ErrDenied {
				t.Fatal("canceled approval accepted")
			}
		case <-time.After(time.Second):
			t.Fatal("canceled caller did not return")
		}
	}
	if len(registryApprovalSlots) != registryApprovalCapacity {
		t.Fatal("cancellation recycled a running slot")
	}
	overflow := newBlockingRegistryApproval(2) // First call would succeed if invoked.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if approveRegistryBridge(ctx, overflow, Binding{}, RegistryBridgePeer{}, [32]byte{}) != ErrDenied || overflow.calls.Load() != 0 {
		t.Fatal("capacity overflow invoked authority")
	}
	// Completing just one late callback restores exactly one usable slot.
	authorities[0].unblock()
	deadline := time.Now().Add(time.Second)
	for len(registryApprovalSlots) != registryApprovalCapacity-1 {
		if time.Now().After(deadline) {
			t.Fatal("completed callback retained its slot")
		}
		time.Sleep(time.Millisecond)
	}
	if approveRegistryBridge(ctx, overflow, Binding{}, RegistryBridgePeer{}, [32]byte{}) != nil || overflow.calls.Load() != 1 {
		t.Fatal("released capacity was not reusable")
	}
}
