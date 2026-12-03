package bridgeauthority

import (
	"context"
	channel "imortal.local/tee-channel"
	"sync"
	"testing"
	"time"
)

// Public callback metadata only. No TLS handshake, key, signature or network.
type imortalTLSClockFunc func(context.Context) (time.Time, error)

func (f imortalTLSClockFunc) Now(c context.Context) (time.Time, error) { return f(c) }

type imortalTLSMutableContext struct {
	context.Context
	mu      sync.Mutex
	end     time.Time
	present bool
}

func (c *imortalTLSMutableContext) Deadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.end, c.present
}
func (c *imortalTLSMutableContext) set(end time.Time, present bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end, c.present = end, present
}
func imortalTLSClockResult(f func() time.Time) (value time.Time, caught any) {
	defer func() { caught = recover() }()
	value = f()
	return
}
func TestI_MortalPublicTLSClockChangedDeadline(t *testing.T) {
	for _, kind := range []string{"shortened", "extended", "removed"} {
		t.Run(kind, func(t *testing.T) {
			deadline := time.Now().Add(time.Second)
			ctx := &imortalTLSMutableContext{Context: context.Background(), end: deadline, present: true}
			clock := imortalTLSClockFunc(func(context.Context) (time.Time, error) {
				switch kind {
				case "shortened":
					ctx.set(time.Now().Add(-time.Second), true)
				case "extended":
					ctx.set(deadline.Add(time.Second), true)
				case "removed":
					ctx.set(time.Time{}, false)
				}
				return time.Unix(1700000000, 0), nil
			})
			value, caught := imortalTLSClockResult(networkTLSClock(ctx, deadline, clock))
			if caught != channel.ErrDenied || !value.IsZero() {
				t.Fatal("changed exchange deadline returned a TLS timestamp")
			}
		})
	}
}
func TestI_MortalPublicTLSClockExpiredBeforeCallback(t *testing.T) {
	deadline := time.Now().Add(-time.Second)
	ctx := &imortalTLSMutableContext{Context: context.Background(), end: deadline, present: true}
	calls := 0
	clock := imortalTLSClockFunc(func(context.Context) (time.Time, error) { calls++; return time.Unix(1700000000, 0), nil })
	_, caught := imortalTLSClockResult(networkTLSClock(ctx, deadline, clock))
	if caught != channel.ErrDenied || calls != 0 {
		t.Fatal("expired exchange reached clock callback")
	}
}
func TestI_MortalPublicTLSClockCanceledBeforeCallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	deadline, _ := ctx.Deadline()
	cancel()
	calls := 0
	clock := imortalTLSClockFunc(func(context.Context) (time.Time, error) { calls++; return time.Unix(1700000000, 0), nil })
	_, caught := imortalTLSClockResult(networkTLSClock(ctx, deadline, clock))
	if caught != channel.ErrDenied || calls != 0 {
		t.Fatal("canceled exchange reached clock callback")
	}
}
func TestI_MortalPublicTLSClockStable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	expected := time.Unix(1700000000, 0)
	value, caught := imortalTLSClockResult(networkTLSClock(ctx, deadline, imortalTLSClockFunc(func(context.Context) (time.Time, error) { return expected, nil })))
	if caught != nil || value != expected {
		t.Fatal("stable public observation rejected")
	}
}
