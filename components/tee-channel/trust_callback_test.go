package teechannel

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

type stalledTrustProvider struct {
	entered, release chan struct{}
	calls            atomic.Int32
}

func (p *stalledTrustProvider) wait()                                           { p.calls.Add(1); close(p.entered); <-p.release }
func (p *stalledTrustProvider) AuthorizeChannel(context.Context, Binding) error { p.wait(); return nil }
func (p *stalledTrustProvider) AuthorizePeer(context.Context, Binding, [32]byte) error {
	p.wait()
	return nil
}
func (p *stalledTrustProvider) Now(context.Context) (time.Time, error) {
	p.wait()
	return time.Unix(100, 0), nil
}
func callTrustFixture(ctx context.Context, kind string, p *stalledTrustProvider) error {
	switch kind {
	case "channel":
		return authorizeChannel(ctx, p, Binding{})
	case "peer":
		return authorizePeer(ctx, p, Binding{}, [32]byte{})
	default:
		value, err := trustedNow(ctx, p)
		if err != nil && !value.IsZero() {
			return fmt.Errorf("late time escaped")
		}
		return err
	}
}
func waitTrustEmpty(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for len(trustCallbackSlots) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("trust callback slot not released")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestTrustCallbackCancellationAndDeadline(t *testing.T) {
	for _, kind := range []string{"channel", "peer", "clock"} {
		for _, mode := range []string{"cancel", "deadline"} {
			t.Run(kind+"-"+mode, func(t *testing.T) {
				p := &stalledTrustProvider{entered: make(chan struct{}), release: make(chan struct{})}
				defer func() { close(p.release); waitTrustEmpty(t) }()
				ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- callTrustFixture(ctx, kind, p) }()
				select {
				case <-p.entered:
				case <-time.After(time.Second):
					t.Fatal("callback not entered")
				}
				if mode == "cancel" {
					cancel()
				} else {
					<-ctx.Done()
				}
				select {
				case err := <-done:
					if err != ErrDenied {
						t.Fatal("late trust callback accepted")
					}
				case <-time.After(350 * time.Millisecond):
					t.Fatal("caller blocked after cancellation")
				}
				if len(trustCallbackSlots) != 1 {
					t.Fatal("running slot released early")
				}
			})
		}
	}
}
func TestTrustCallbackSharedCapacity(t *testing.T) {
	waitTrustEmpty(t)
	providers := make([]*stalledTrustProvider, trustCallbackCapacity)
	defer func() {
		for _, p := range providers {
			if p != nil {
				close(p.release)
			}
		}
		waitTrustEmpty(t)
	}()
	for i := range providers {
		p := &stalledTrustProvider{entered: make(chan struct{}), release: make(chan struct{})}
		providers[i] = p
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		done := make(chan error, 1)
		kind := []string{"channel", "peer", "clock"}[i%3]
		go func() { done <- callTrustFixture(ctx, kind, p) }()
		select {
		case <-p.entered:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("fixture did not enter")
		}
		cancel()
		select {
		case err := <-done:
			if err != ErrDenied {
				t.Fatal("canceled callback accepted")
			}
		case <-time.After(time.Second):
			t.Fatal("caller did not return")
		}
	}
	if len(trustCallbackSlots) != trustCallbackCapacity {
		t.Fatal("running slots recycled")
	}
	overflow := &stalledTrustProvider{entered: make(chan struct{}), release: make(chan struct{})}
	close(overflow.release)
	for _, kind := range []string{"channel", "peer", "clock"} {
		if callTrustFixture(context.Background(), kind, overflow) != ErrDenied || overflow.calls.Load() != 0 {
			t.Fatal("overflow invoked provider")
		}
	}
	// Registry and native approval pools must not be consumed by trust calls.
	if len(registryApprovalSlots) != 0 || len(nativeApprovalSlots) != 0 {
		t.Fatal("approval pools unexpectedly coupled")
	}
}
func TestTrustCallbackPolicy(t *testing.T) {
	for _, mode := range []string{"nil-context", "canceled", "nil-callback", "panic", "error", "success", "five-second-bound", "short-parent"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var caller context.Context = ctx
			calls := 0
			fn := func(b context.Context) (int, error) {
				calls++
				deadline, ok := b.Deadline()
				if !ok || time.Until(deadline) > 5*time.Second {
					return 0, ErrDenied
				}
				if mode == "short-parent" && deadline.After(func() time.Time { d, _ := ctx.Deadline(); return d }()) {
					return 0, ErrDenied
				}
				if mode == "panic" {
					panic("synthetic-private-error")
				}
				if mode == "error" {
					return 99, fmt.Errorf("synthetic-private-error")
				}
				return 99, nil
			}
			switch mode {
			case "nil-context":
				caller = nil
			case "canceled":
				cancel()
			case "nil-callback":
				fn = nil
			case "five-second-bound":
				caller = context.Background()
			}
			value, err := boundedTrustCall(caller, fn)
			wantSuccess := mode == "success" || mode == "five-second-bound" || mode == "short-parent"
			if wantSuccess {
				if value != 99 || err != nil || calls != 1 {
					t.Fatal("valid observation rejected")
				}
			} else if value != 0 || err != ErrDenied {
				t.Fatal("invalid callback leaked output")
			}
			if (mode == "nil-context" || mode == "canceled" || mode == "nil-callback") && calls != 0 {
				t.Fatal("invalid input invoked provider")
			}
			waitTrustEmpty(t)
		})
	}
}
