//go:build linux && !android

package teechannel

import (
	"context"
	"encoding/binary"
	"fmt"
	"golang.org/x/sys/unix"
	"sync/atomic"
	"testing"
	"time"
)

type nativeApprovalBlocker struct{ *blockingRegistryApproval }

func (a *nativeApprovalBlocker) AuthorizeHandoff(ctx context.Context, _ ServerChannelInfo, _ NativeHandoffPeer, _ NativeHandoffScope, _ uint32, _ byte) error {
	return a.AuthorizeRegistryBridge(ctx, Binding{}, RegistryBridgePeer{}, [32]byte{})
}

func TestNativeHandoffUncooperativeApproval(t *testing.T) {
	for _, mode := range []string{"cancel", "deadline"} {
		for phase := int32(1); phase <= 3; phase++ {
			t.Run(fmt.Sprintf("%s-%d", mode, phase), func(t *testing.T) {
				session, client, _, _, _, _ := serverSessionFixture(t)
				defer client.Close()
				info, err := session.Info()
				if err != nil {
					t.Fatal(err)
				}
				digest, err := NativeHandoffInfoDigest(info)
				if err != nil {
					t.Fatal(err)
				}
				scope := NativeHandoffScope{InfoDigest: digest}
				scope.Grant[0] = 1
				pair := registrySocketPair(t)
				defer unix.Close(pair[0])
				rp := registryPeer()
				peer := NativeHandoffPeer{ActorPID: rp.ActorPID, ActorUID: rp.ActorUID, CreatorPID: rp.CreatorPID, CreatorUID: rp.CreatorUID}
				ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
				defer cancel()
				a := &nativeApprovalBlocker{newBlockingRegistryApproval(phase)}
				defer a.unblock()
				done := make(chan error, 1)
				go func() { done <- ServeNativeHandoff(ctx, pair[1], peer, scope, session, a) }()
				frame := make([]byte, 52)
				copy(frame, nativeHandoffMagic)
				frame[8] = 1
				frame[9] = 1
				binary.BigEndian.PutUint32(frame[12:16], 1)
				copy(frame[20:], scope.Grant[:])
				if _, err := unix.SendmsgN(pair[0], frame, nil, nil, unix.MSG_NOSIGNAL); err != nil {
					t.Fatal(err)
				}
				select {
				case <-a.entered:
				case <-time.After(2 * time.Second):
					t.Fatal("approval phase not reached")
				}
				if mode == "cancel" {
					cancel()
				} else {
					<-ctx.Done()
				}
				select {
				case err := <-done:
					if err != ErrDenied {
						t.Fatal("stalled approval accepted")
					}
				case <-time.After(350 * time.Millisecond):
					t.Fatal("handoff remained blocked after cancellation")
				}
				a.unblock()
				select {
				case <-a.finished:
				case <-time.After(time.Second):
					t.Fatal("fixture callback did not exit")
				}
				if a.calls.Load() != phase {
					t.Fatal("late result continued handoff")
				}
				n, _, _, _, _ := unix.Recvmsg(pair[0], make([]byte, 512), nil, unix.MSG_DONTWAIT)
				if n > 0 {
					t.Fatal("metadata forwarded after denied approval")
				}
			})
		}
	}
}

func waitNativeApprovalEmpty(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for len(nativeApprovalSlots) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("native approval slot retained after callback exit")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNativeApprovalSharedStalledCapacity(t *testing.T) {
	waitNativeApprovalEmpty(t)
	blockers := make([]*blockingRegistryApproval, nativeApprovalCapacity)
	cancels := make([]context.CancelFunc, nativeApprovalCapacity)
	defer func() {
		for i, a := range blockers {
			if cancels[i] != nil {
				cancels[i]()
			}
			if a != nil {
				a.unblock()
			}
		}
		waitNativeApprovalEmpty(t)
	}()
	for i := range blockers {
		a := newBlockingRegistryApproval(1)
		blockers[i] = a
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cancels[i] = cancel
		done := make(chan error, 1)
		fn := func() error { return a.AuthorizeRegistryBridge(ctx, Binding{}, RegistryBridgePeer{}, [32]byte{}) }
		// Launch/start and handoff paths must consume the same capacity.
		if i%2 == 0 {
			go func() { done <- approveWorker(ctx, fn) }()
		} else {
			go func() { done <- approveNativeAuthority(ctx, 5*time.Second, fn) }()
		}
		select {
		case <-a.entered:
		case <-time.After(time.Second):
			t.Fatal("fixture callback not entered")
		}
		cancel()
		select {
		case err := <-done:
			if err != ErrDenied {
				t.Fatal("canceled approval accepted")
			}
		case <-time.After(time.Second):
			t.Fatal("caller did not return")
		}
	}
	if len(nativeApprovalSlots) != nativeApprovalCapacity {
		t.Fatal("running callback slot recycled")
	}
	var calls atomic.Int32
	fn := func() error { calls.Add(1); return nil }
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if approveWorker(ctx, fn) != ErrDenied || approveNativeAuthority(ctx, 5*time.Second, fn) != ErrDenied || calls.Load() != 0 {
		t.Fatal("overflow invoked authority")
	}
	blockers[0].unblock()
	deadline := time.Now().Add(time.Second)
	for len(nativeApprovalSlots) != nativeApprovalCapacity-1 {
		if time.Now().After(deadline) {
			t.Fatal("completed callback did not free capacity")
		}
		time.Sleep(time.Millisecond)
	}
	if approveWorker(ctx, fn) != nil || calls.Load() != 1 {
		t.Fatal("released capacity unavailable")
	}
}

func TestNativeApprovalContextPolicy(t *testing.T) {
	for _, mode := range []string{"nil-context", "unbounded", "expired", "too-long", "invalid-limit", "nil-callback", "panic", "success"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var caller context.Context = ctx
			limit := 5 * time.Second
			calls := 0
			fn := func() error {
				calls++
				if mode == "panic" {
					panic("synthetic-private-error")
				}
				return nil
			}
			switch mode {
			case "nil-context":
				caller = nil
			case "unbounded":
				caller = context.Background()
			case "expired":
				cancel()
			case "too-long":
				limit = time.Millisecond
			case "invalid-limit":
				limit = 61 * time.Second
			case "nil-callback":
				fn = nil
			}
			err := approveNativeAuthority(caller, limit, fn)
			want := 0
			if mode == "panic" || mode == "success" {
				want = 1
			}
			if calls != want || mode == "success" && err != nil || mode != "success" && err != ErrDenied {
				t.Fatal("approval policy failure")
			}
			waitNativeApprovalEmpty(t)
		})
	}
}
