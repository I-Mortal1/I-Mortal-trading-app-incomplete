package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	channel "imortal.local/tee-channel"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Public denial fixtures only. No private key, signer, signature or approval.
type imortalLateContext struct {
	context.Context
	mu       sync.Mutex
	deadline time.Time
}

func (c *imortalLateContext) Deadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline, true
}
func (c *imortalLateContext) expire() {
	c.mu.Lock()
	c.deadline = time.Now().Add(-time.Second)
	c.mu.Unlock()
}

type imortalPublicClock func(context.Context) (time.Time, error)

func (f imortalPublicClock) Now(c context.Context) (time.Time, error) { return f(c) }

type imortalPublicTransport struct{ calls atomic.Int32 }

func (t *imortalPublicTransport) ExchangeControlHostApproval(context.Context, [132]byte) ([120]byte, error) {
	t.calls.Add(1)
	return [120]byte{}, nil
}
func imortalPublicApproval(clock imortalPublicClock, t *imortalPublicTransport) *SignedControlHostApproval {
	curve := elliptic.P256()
	return &SignedControlHostApproval{key: &ecdsa.PublicKey{Curve: curve, X: curve.Params().Gx, Y: curve.Params().Gy}, clock: clock, transport: t}
}
func imortalCheckApproval(a *SignedControlHostApproval, c context.Context) error {
	return a.AuthorizeControlHost(c, channel.Binding{}, channel.RegistryBridgePeer{ActorPID: 101, CreatorPID: 202, ActorUID: 1000, CreatorUID: 1000}, [32]byte{1}, ControlHostCurrent)
}
func TestI_MortalPublicCurrentBusyDeniesWithoutQueue(t *testing.T) {
	g := &ControlHostCurrentGate{}
	g.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- g.CheckAndReserve(nil, nil, nil) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("busy admitted")
		}
		if g.used {
			t.Error("busy attempt mutated state")
		}
		g.mu.Unlock()
	case <-time.After(250 * time.Millisecond):
		g.mu.Unlock()
		<-done
		t.Error("busy current gate queued")
	}
}
func TestI_MortalPublicReplayBusyDeniesWithoutQueue(t *testing.T) {
	g := &ControlHostReplayGate{}
	g.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- g.CheckAndBurn(nil, nil, nil) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("busy admitted")
		}
		if g.used {
			t.Error("busy attempt mutated state")
		}
		g.mu.Unlock()
	case <-time.After(250 * time.Millisecond):
		g.mu.Unlock()
		<-done
		t.Error("busy replay gate queued")
	}
}
func TestI_MortalPublicClockCannotChangeDeadlineBeforeTransport(t *testing.T) {
	c := &imortalLateContext{Context: context.Background(), deadline: time.Now().Add(time.Second)}
	transport := &imortalPublicTransport{}
	a := imortalPublicApproval(func(context.Context) (time.Time, error) { c.expire(); return time.Unix(1800000000, 0), nil }, transport)
	if imortalCheckApproval(a, c) == nil {
		t.Fatal("invalid receipt admitted")
	}
	if transport.calls.Load() != 0 {
		t.Fatal("expired or changed deadline advanced to transport")
	}
}
func TestI_MortalPublicClockMutexBusyDeniesWithoutQueue(t *testing.T) {
	c := &imortalLateContext{Context: context.Background(), deadline: time.Now().Add(time.Second)}
	transport := &imortalPublicTransport{}
	a := imortalPublicApproval(func(context.Context) (time.Time, error) { return time.Unix(1800000000, 0), nil }, transport)
	a.clockMu.Lock()
	done := make(chan error, 1)
	go func() { done <- imortalCheckApproval(a, c) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("busy clock admitted")
		}
		a.clockMu.Unlock()
	case <-time.After(250 * time.Millisecond):
		a.clockMu.Unlock()
		<-done
		t.Error("clock mutex queued")
	}
}
