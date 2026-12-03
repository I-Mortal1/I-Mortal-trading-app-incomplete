package teechannel

import (
	"context"
	"time"
)

// A distinct approval domain from registry IPC. Pins must come from independent
// measured enrollment, never the first packet. Digest is the exact request hash;
// role and TPM binding are passed separately. This port grants no signer access.
type ProviderBridgeAuthority interface {
	AuthorizeProviderBridge(context.Context, Binding, RegistryBridgePeer, uint32, [32]byte) error
}

var providerBridgeApprovalSlots = make(chan struct{}, 32)

func approveProviderBridge(ctx context.Context, a ProviderBridgeAuthority, b Binding, p RegistryBridgePeer, role uint32, digest [32]byte) error {
	if ctx == nil || ctx.Err() != nil || a == nil || role < 1 || role > 2 || digest == [32]byte{} {
		return ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return ErrDenied
	}
	select {
	case providerBridgeApprovalSlots <- struct{}{}:
	default:
		return ErrDenied
	}
	done := make(chan error, 1)
	go func() {
		defer func() { <-providerBridgeApprovalSlots }()
		err := ErrDenied
		defer func() { _ = recover(); done <- err }()
		if ctx.Err() == nil && a.AuthorizeProviderBridge(ctx, b, p, role, digest) == nil && ctx.Err() == nil {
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
