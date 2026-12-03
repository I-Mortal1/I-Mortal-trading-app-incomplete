package teechannel

import (
	"context"
	"testing"
	"time"
)

type handshakeContextKey struct{}
type silentHandshakeDeadline struct {
	context.Context
	end time.Time
}

func (c silentHandshakeDeadline) Deadline() (time.Time, bool) { return c.end, true }

func TestServerHandshakeBudget(t *testing.T) {
	t.Run("nil-parent", func(t *testing.T) {
		if b, err := newServerHandshakeBudget(nil); b != nil || err != ErrDenied {
			t.Fatal("nil handshake accepted")
		}
	})
	t.Run("canceled-parent", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if b, err := newServerHandshakeBudget(ctx); b != nil || err != ErrDenied {
			t.Fatal("canceled handshake accepted")
		}
	})
	t.Run("expired-with-delayed-notification", func(t *testing.T) {
		ctx := silentHandshakeDeadline{context.Background(), time.Now().Add(-time.Second)}
		if ctx.Err() != nil {
			t.Fatal("fixture requires delayed cancellation")
		}
		if b, err := newServerHandshakeBudget(ctx); b != nil || err != ErrDenied {
			t.Fatal("expired budget accepted")
		}
	})
	t.Run("values-and-short-parent", func(t *testing.T) {
		base := context.WithValue(context.Background(), handshakeContextKey{}, "public-scope")
		parent, cancel := context.WithTimeout(base, time.Second)
		defer cancel()
		b, err := newServerHandshakeBudget(parent)
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop, err := b.phaseContext()
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		actual, _ := ctx.Deadline()
		expected, _ := parent.Deadline()
		if !actual.Equal(expected) || ctx.Value(handshakeContextKey{}) != "public-scope" {
			t.Fatal("handshake scope or inherited deadline lost")
		}
	})
	t.Run("background-capped-once", func(t *testing.T) {
		before := time.Now()
		b, err := newServerHandshakeBudget(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		first, cancel, err := b.phaseContext()
		if err != nil {
			t.Fatal(err)
		}
		d1, _ := first.Deadline()
		cancel()
		if d1.Before(before) || d1.Sub(before) > 5*time.Second+50*time.Millisecond {
			t.Fatal("uncapped handshake budget")
		}
		second, stop, err := b.phaseContext()
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		d2, _ := second.Deadline()
		if !d1.Equal(d2) || second.Err() != nil {
			t.Fatal("phase reset deadline or inherited previous phase cancellation")
		}
	})
	t.Run("parent-cancel-after-first-phase", func(t *testing.T) {
		parent, stop := context.WithCancel(context.Background())
		defer stop()
		b, err := newServerHandshakeBudget(parent)
		if err != nil {
			t.Fatal(err)
		}
		_, cancel, err := b.phaseContext()
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		stop()
		ctx, cancelAgain, err := b.phaseContext()
		defer cancelAgain()
		if ctx != nil || err != ErrDenied || b.current() {
			t.Fatal("detached verification phase accepted")
		}
	})
	t.Run("elapsed-between-phases-no-refresh", func(t *testing.T) {
		parent, stop := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer stop()
		b, err := newServerHandshakeBudget(parent)
		if err != nil {
			t.Fatal(err)
		}
		_, cancel, err := b.phaseContext()
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		<-parent.Done()
		ctx, cancelAgain, err := b.phaseContext()
		defer cancelAgain()
		if ctx != nil || err != ErrDenied {
			t.Fatal("expired phase received new allowance")
		}
	})
	t.Run("cancel-propagates-to-active-phase", func(t *testing.T) {
		parent, stop := context.WithCancel(context.Background())
		defer stop()
		b, err := newServerHandshakeBudget(parent)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel, err := b.phaseContext()
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		stop()
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("handshake cancellation lost")
		}
	})
	t.Run("late-result-direct-local-budget-check", func(t *testing.T) {
		parent := silentHandshakeDeadline{context.Background(), time.Now().Add(30 * time.Millisecond)}
		b, err := newServerHandshakeBudget(parent)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(parent.end) + time.Millisecond)
		if parent.Err() != nil || b.current() {
			t.Fatal("elapsed budget relies on cancellation notification")
		}
	})
}
