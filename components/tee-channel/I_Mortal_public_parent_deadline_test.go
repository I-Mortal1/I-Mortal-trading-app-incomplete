package teechannel

import (
	"context"
	"sync"
	"testing"
	"time"
)

// Deliberately invalid mutable Context fixture; no keys/signatures/providers.
type imortalMutableParent struct {
	context.Context
	mu      sync.Mutex
	end     time.Time
	present bool
}

func (c *imortalMutableParent) Deadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.end, c.present
}
func (c *imortalMutableParent) change(end time.Time, present bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end, c.present = end, present
}
func TestI_MortalHandshakeDeadlineIdentity(t *testing.T) {
	for _, mode := range []string{"shortened", "extended", "removed", "added", "stable"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			parent := &imortalMutableParent{Context: context.Background(), end: now.Add(time.Second), present: mode != "added"}
			b, err := newServerHandshakeBudget(parent)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "shortened":
				parent.change(now.Add(-time.Second), true)
			case "extended":
				parent.change(now.Add(2*time.Second), true)
			case "removed":
				parent.change(time.Time{}, false)
			case "added":
				parent.change(now.Add(time.Second), true)
			}
			if mode == "stable" {
				if !b.current() {
					t.Fatal("stable context denied")
				}
				return
			}
			if b.current() {
				t.Error("changed parent deadline accepted")
			}
			child, cancel, err := b.phaseContext()
			defer cancel()
			if child != nil || err != ErrDenied {
				t.Error("changed parent obtained a verification phase")
			}
		})
	}
}
func TestI_MortalClockObservationParentIdentity(t *testing.T) {
	parent := &imortalMutableParent{Context: context.Background(), end: time.Now().Add(time.Second), present: true}
	c := &serverSessionClock{delegate: imortalObservationClock(func(context.Context) (time.Time, error) {
		parent.change(time.Now().Add(-time.Second), true)
		return time.Unix(1800000000, 0), nil
	})}
	if _, err := c.Now(parent); err != ErrDenied {
		t.Error("changed-parent clock observation accepted")
	}
	if !c.last.IsZero() {
		t.Error("changed-parent observation committed to history")
	}
}
