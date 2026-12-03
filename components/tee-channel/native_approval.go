package teechannel

import (
	"context"
	"time"
)

// Shared across worker-launch, worker-started and native handoff approvals.
// Independent of registry capacity. A canceled caller must not release a slot
// while its callback still runs. Process supervision remains mandatory.
const nativeApprovalCapacity = 32

var nativeApprovalSlots = make(chan struct{}, nativeApprovalCapacity)

// Only public enrolled metadata may be captured in fn, never payloads or keys.
func approveNativeAuthority(ctx context.Context, limit time.Duration, fn func() error) error {
	if ctx == nil || ctx.Err() != nil || fn == nil || limit <= 0 || limit > 60*time.Second {
		return ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > limit {
		return ErrDenied
	}
	select {
	case nativeApprovalSlots <- struct{}{}:
	default:
		return ErrDenied
	}
	done := make(chan error, 1)
	go func() {
		defer func() { <-nativeApprovalSlots }()
		err := ErrDenied
		defer func() { _ = recover(); done <- err }()
		if ctx.Err() == nil && fn() == nil && ctx.Err() == nil {
			err = nil
		}
	}()
	select {
	case err := <-done:
		if err == nil && ctx.Err() == nil {
			return nil
		}
	case <-ctx.Done():
	}
	return ErrDenied
}
