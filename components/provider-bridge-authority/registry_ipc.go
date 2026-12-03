package bridgeauthority

import (
	"context"
	channel "imortal.local/tee-channel"
	"time"
)

// Independently accepted measured-process approval, separate from receipt trust.
type ExecutionRegistryIPCApproval interface {
	AuthorizeExecutionRegistryIPC(context.Context, channel.Binding, channel.RegistryBridgePeer, [32]byte) error
}

var executionIPCApprovalSlots = make(chan struct{}, 32)

func executionRegistryApproved(ctx context.Context, a ExecutionRegistryIPCApproval, b channel.Binding, p channel.RegistryBridgePeer, d [32]byte) error {
	if ctx == nil || a == nil || ctx.Err() != nil {
		return channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return channel.ErrDenied
	}
	select {
	case executionIPCApprovalSlots <- struct{}{}:
	default:
		return channel.ErrDenied
	}
	done := make(chan error, 1)
	go func() {
		err := channel.ErrDenied
		defer func() { _ = recover(); <-executionIPCApprovalSlots; done <- err }()
		if ctx.Err() == nil && a.AuthorizeExecutionRegistryIPC(ctx, b, p, d) == nil && ctx.Err() == nil {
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
	return channel.ErrDenied
}
