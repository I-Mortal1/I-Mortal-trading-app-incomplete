package teechannel

import (
	"context"
	"sync/atomic"
	"time"
)

// I_Mortal shared local verification budget, not authenticated UTC or approval.
// Each TLS phase gets a scoped child of the SAME handshake parent and absolute
// deadline. Canceling a completed phase does not cancel a later phase, but parent
// cancellation/deadline and elapsed budget always deny. Blocking providers still
// require external process containment; this does not cancel a hardware command.
type serverHandshakeBudget struct {
	parent       context.Context
	deadline     time.Time
	inherited    time.Time
	hasInherited bool
	retired      atomic.Bool
}

func newServerHandshakeBudget(parent context.Context) (*serverHandshakeBudget, error) {
	if parent == nil || parent.Err() != nil {
		return nil, ErrDenied
	}
	deadline := time.Now().Add(5 * time.Second)
	inherited, hasInherited := parent.Deadline()
	if hasInherited && inherited.Before(deadline) {
		deadline = inherited
	}
	b := &serverHandshakeBudget{parent: parent, deadline: deadline, inherited: inherited, hasInherited: hasInherited}
	if !b.current() {
		return nil, ErrDenied
	}
	return b, nil
}

func (b *serverHandshakeBudget) current() bool {
	if b == nil {
		return false
	}
	if b.retired.Load() {
		return false
	}
	if b.parent == nil || b.parent.Err() != nil {
		b.retired.Store(true)
		return false
	}
	// Context deadlines are immutable by contract. Reject a provider that changes
	// the inherited identity rather than mixing it with an earlier budget.
	inherited, present := b.parent.Deadline()
	if present != b.hasInherited || present && !inherited.Equal(b.inherited) {
		b.retired.Store(true)
		return false
	}
	remaining := time.Until(b.deadline)
	if remaining <= 0 || remaining > 5*time.Second {
		b.retired.Store(true)
		return false
	}
	return !b.retired.Load()
}

func (b *serverHandshakeBudget) phaseContext() (context.Context, context.CancelFunc, error) {
	if !b.current() {
		return nil, func() {}, ErrDenied
	}
	ctx, cancel := context.WithDeadline(b.parent, b.deadline)
	if !b.current() || ctx.Err() != nil {
		cancel()
		return nil, func() {}, ErrDenied
	}
	return ctx, cancel, nil
}
