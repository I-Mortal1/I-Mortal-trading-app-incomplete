package bridgeauthority

import (
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	channel "imortal.local/tee-channel"
	"time"
)

// Fixed-purpose approval transport, distinct from bridge and registry receipt RPC.
type ExecutionIPCApprovalNetwork struct{ network *NetworkExchange }

var _ ExecutionIPCApprovalTransport = (*ExecutionIPCApprovalNetwork)(nil)

func NewExecutionIPCApprovalNetwork(c NetworkConfig) (*ExecutionIPCApprovalNetwork, error) {
	if c.Signer == nil || !c.Signer.HasTPMDevice(c.Binding, c.DeviceIdentity) {
		return nil, channel.ErrDenied
	}
	n, err := NewNetworkExchange(c)
	if err != nil {
		return nil, channel.ErrDenied
	}
	return &ExecutionIPCApprovalNetwork{network: n}, nil
}

// Ephemeral software signer seam is unexported and used only in package tests.
func newExecutionIPCApprovalNetwork(c NetworkConfig, s crypto.Signer) (*ExecutionIPCApprovalNetwork, error) {
	n, err := newNetworkExchange(c, s)
	if err != nil {
		return nil, channel.ErrDenied
	}
	return &ExecutionIPCApprovalNetwork{network: n}, nil
}
func (n *ExecutionIPCApprovalNetwork) ExchangeExecutionIPCApproval(ctx context.Context, request [132]byte) ([120]byte, error) {
	var zero [120]byte
	if n == nil || n.network == nil || n.network.signer == nil || ctx == nil || ctx.Err() != nil || string(request[:8]) != "IMERQ001" || binary.BigEndian.Uint64(request[8:16]) == 0 {
		return zero, channel.ErrDenied
	}
	role := binary.BigEndian.Uint32(request[16:20])
	expected := bindingHash(n.network.binding)
	var bound [32]byte
	copy(bound[:], request[20:52])
	actor, creator := binary.BigEndian.Uint32(request[52:56]), binary.BigEndian.Uint32(request[60:64])
	if role != 3 || bound != expected || actor == 0 || creator == 0 || actor > 0x7fffffff || creator > 0x7fffffff || actor == creator || binary.BigEndian.Uint32(request[56:60]) == 0 || binary.BigEndian.Uint32(request[64:68]) == 0 || bytes.Equal(request[68:100], make([]byte, 32)) || bytes.Equal(request[100:], make([]byte, 32)) {
		return zero, channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return zero, channel.ErrDenied
	}
	select {
	case networkSlots <- struct{}{}:
	default:
		return zero, channel.ErrDenied
	}
	type outcome struct {
		packet [120]byte
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result := outcome{err: channel.ErrDenied}
		defer func() { _ = recover(); <-networkSlots; done <- result }()
		raw, err := n.network.exchangeFrame(ctx, request[:], deadline, "imortal-execution-registry-approval/1", 120, 120)
		var packet [120]byte
		if err == nil {
			copy(packet[:], raw)
		}
		if err == nil && networkDeadlineCurrent(ctx, deadline) {
			result = outcome{packet: packet}
		}
	}()
	select {
	case result := <-done:
		if result.err == nil && networkDeadlineCurrent(ctx, deadline) {
			return result.packet, nil
		}
	case <-ctx.Done():
	}
	return zero, channel.ErrDenied
}
