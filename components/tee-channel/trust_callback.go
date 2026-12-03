package teechannel

import (
	"context"
	"time"
)

// Independent of registry/native approval pools. Only public metadata and
// trusted-time observations may cross this boundary. A stalled callback retains
// its slot until it exits; host-level containment remains required.
const trustCallbackCapacity = 32

var trustCallbackSlots = make(chan struct{}, trustCallbackCapacity)

type trustCallbackResult[T any] struct {
	value T
	err   error
}

func boundedTrustCall[T any](ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	return boundedCallbackCall(ctx, trustCallbackSlots, fn)
}
func boundedCallbackCall[T any](ctx context.Context, slots chan struct{}, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil || ctx.Err() != nil || fn == nil || slots == nil {
		return zero, ErrDenied
	}
	// I_Mortal direct elapsed-time checks also cover delayed cancellation
	// notification. This local budget is not authenticated UTC or admission.
	budget, err := newServerHandshakeBudget(ctx)
	if err != nil {
		return zero, ErrDenied
	}
	bounded, cancel, err := budget.phaseContext()
	if err != nil {
		return zero, ErrDenied
	}
	defer cancel()
	select {
	case slots <- struct{}{}:
	default:
		return zero, ErrDenied
	}
	done := make(chan trustCallbackResult[T], 1)
	go func() {
		defer func() { <-slots }()
		result := trustCallbackResult[T]{err: ErrDenied}
		defer func() { _ = recover(); done <- result }()
		if bounded.Err() == nil && budget.current() {
			value, err := fn(bounded)
			if err == nil && bounded.Err() == nil && budget.current() {
				result = trustCallbackResult[T]{value: value}
			}
		}
	}()
	select {
	case result := <-done:
		if result.err == nil && bounded.Err() == nil && budget.current() {
			return result.value, nil
		}
	case <-bounded.Done():
	}
	return zero, ErrDenied
}

func authorizeChannel(ctx context.Context, authority Authority, binding Binding) error {
	if authority == nil {
		return ErrDenied
	}
	_, err := boundedTrustCall(ctx, func(bounded context.Context) (struct{}, error) {
		return struct{}{}, authority.AuthorizeChannel(bounded, binding)
	})
	return err
}
func authorizePeer(ctx context.Context, authority PeerAuthority, binding Binding, peer [32]byte) error {
	if authority == nil {
		return ErrDenied
	}
	_, err := boundedTrustCall(ctx, func(bounded context.Context) (struct{}, error) {
		return struct{}{}, authority.AuthorizePeer(bounded, binding, peer)
	})
	return err
}
func trustedNow(ctx context.Context, clock Clock) (time.Time, error) {
	if clock == nil {
		return time.Time{}, ErrDenied
	}
	return boundedTrustCall(ctx, func(bounded context.Context) (time.Time, error) { return clock.Now(bounded) })
}
