package teechannel

import (
	"context"
	"time"
)

// Creator credentials identify the factory that made the inherited socket pair;
// Actor credentials identify the actual guarded native sender on every packet.
// Neither identity is learned/approved from the first untrusted packet.
type RegistryBridgePeer struct {
	ActorPID   int32
	ActorUID   uint32
	CreatorPID int32
	CreatorUID uint32
}
type RegistryBridgeAuthority interface {
	AuthorizeRegistryBridge(context.Context, Binding, RegistryBridgePeer, [32]byte) error
}

// Process-wide, fail-closed capacity: cancellation must not recycle a slot
// while the callback is still running. This bounds stalled callbacks across
// distinct transport instances; it does not replace host process supervision.
const registryApprovalCapacity = 32

var registryApprovalSlots = make(chan struct{}, registryApprovalCapacity)

// Public metadata only. A late result is never authorization. A callback that
// ignores ctx cannot be killed by Go: the dedicated host still needs external
// process supervision and bounded instance capacity. The bridge must retire.
func approveRegistryBridge(ctx context.Context, authority RegistryBridgeAuthority, binding Binding, peer RegistryBridgePeer, digest [32]byte) error {
	if ctx == nil || authority == nil || ctx.Err() != nil {
		return ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return ErrDenied
	}
	select {
	case registryApprovalSlots <- struct{}{}:
	default:
		return ErrDenied
	}
	done := make(chan error, 1)
	go func() {
		defer func() { <-registryApprovalSlots }()
		err := ErrDenied
		defer func() { _ = recover(); done <- err }()
		if ctx.Err() == nil && authority.AuthorizeRegistryBridge(ctx, binding, peer, digest) == nil && ctx.Err() == nil {
			err = nil
		}
	}()
	select {
	case err := <-done:
		if err == nil && ctx.Err() == nil {
			return nil
		}
		return ErrDenied
	case <-ctx.Done():
		return ErrDenied
	}
}
