package teechannel

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrustCallbackElapsedDeadline(t *testing.T) {
	t.Run("expired-parent-without-notification", func(t *testing.T) {
		parent := silentHandshakeDeadline{context.Background(), time.Now().Add(-time.Second)}
		var calls atomic.Int32
		slots := make(chan struct{}, 1)
		value, err := boundedCallbackCall(parent, slots, func(context.Context) (string, error) {
			calls.Add(1)
			return "public-result", nil
		})
		if err != ErrDenied || value != "" || calls.Load() != 0 || len(slots) != 0 {
			t.Fatal("expired parent reached provider or returned output")
		}
	})
	t.Run("late-success-without-notification", func(t *testing.T) {
		parent := silentHandshakeDeadline{context.Background(), time.Now().Add(50 * time.Millisecond)}
		slots := make(chan struct{}, 1)
		var calls atomic.Int32
		value, err := boundedCallbackCall(parent, slots, func(ctx context.Context) (string, error) {
			calls.Add(1)
			time.Sleep(time.Until(parent.end) + time.Millisecond)
			return "late-public-result", nil
		})
		if parent.Err() != nil || err != ErrDenied || value != "" || calls.Load() != 1 {
			t.Fatal("late provider success escaped local budget")
		}
	})
	t.Run("current-public-result", func(t *testing.T) {
		parent, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		value, err := boundedCallbackCall(parent, make(chan struct{}, 1), func(ctx context.Context) (string, error) {
			if ctx.Err() != nil {
				return "", ErrDenied
			}
			return "public-result", nil
		})
		if err != nil || value != "public-result" {
			t.Fatal("current provider result rejected")
		}
	})
}
