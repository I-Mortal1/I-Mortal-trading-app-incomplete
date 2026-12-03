package bridgeauthority

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/hex"
	channel "imortal.local/tee-channel"
	"sync/atomic"
)

// Trusted compiled role input, never a browser/model/JSON configuration API.
// Both network Clock fields must be nil: this role installs the single accepted
// clock below into all three verifiers/transports. Public metadata only.
type ExecutionRegistryRoleConfig struct {
	Registry        RegistryNetworkConfig
	ApprovalNetwork NetworkConfig
	ApprovalKey     *ecdsa.PublicKey
	ApprovalSPKI    [32]byte
	ApprovalEpoch   uint64
	Clock           channel.Clock
}

// A dedicated shared VM-backend role, not an installed supervisor or release.
// The exact signed approver is composed internally; callers cannot replace it
// with a boolean callback or pass a separately constructed mismatched transport.
type ExecutionRegistryRole struct {
	postExec       *ExecutionRegistryPostExecGuard
	processSandbox *ExecutionRegistryProcessSandbox
	bootstrap      *ExecutionRegistryBootstrap
	registry       *RegistryNetworkExchange
	approval       *SignedExecutionIPCApproval
	used           atomic.Bool
}

func NewExecutionRegistryRole(c ExecutionRegistryRoleConfig) (*ExecutionRegistryRole, error) {
	if c.Registry.Network.Signer == nil || c.Registry.Network.Signer != c.ApprovalNetwork.Signer || c.Registry.Network.DeviceIdentity != c.ApprovalNetwork.DeviceIdentity || !c.Registry.Network.Signer.HasTPMDevice(c.Registry.Network.Binding, c.Registry.Network.DeviceIdentity) {
		return nil, channel.ErrDenied
	}
	return newExecutionRegistryRole(c, c.Registry.Network.Signer)
}

// Ephemeral signer seam for package fixtures only; not a public software fallback.
func newExecutionRegistryRole(c ExecutionRegistryRoleConfig, signer crypto.Signer) (*ExecutionRegistryRole, error) {
	if c.Clock == nil || c.Registry.Network.Clock != nil || c.ApprovalNetwork.Clock != nil || signer == nil || c.Registry.Network.Binding != c.ApprovalNetwork.Binding || c.Registry.Network.Address == c.ApprovalNetwork.Address || c.Registry.Network.ServerCertificate == c.ApprovalNetwork.ServerCertificate || hex.EncodeToString(c.ApprovalSPKI[:]) == c.Registry.KeyFingerprint {
		return nil, channel.ErrDenied
	}
	// Constructors snapshot public certificates, roots, key and scalar scope. No
	// network, key discovery, approval or private operation occurs during assembly.
	c.Registry.Network.Clock = c.Clock
	c.ApprovalNetwork.Clock = c.Clock
	registry, err := newRegistryNetworkExchange(c.Registry, signer)
	if err != nil {
		return nil, channel.ErrDenied
	}
	network, err := newExecutionIPCApprovalNetwork(c.ApprovalNetwork, signer)
	if err != nil {
		return nil, channel.ErrDenied
	}
	approval, err := NewSignedExecutionIPCApproval(ExecutionIPCApprovalConfig{Binding: c.Registry.Network.Binding, Key: c.ApprovalKey, AuthoritySPKI: c.ApprovalSPKI, Epoch: c.ApprovalEpoch, Clock: c.Clock, Transport: network})
	if err != nil {
		return nil, channel.ErrDenied
	}
	return &ExecutionRegistryRole{registry: registry, approval: approval}, nil
}

// Serve burns this role's attempt even on invalid input. On a fresh attempt,
// ServeExecutionRegistryIPC takes descriptor ownership. A repeated/nil-role
// attempt denies before taking ownership of an additional caller descriptor.
// A materialized role additionally pins fd3, startup lease and peer. Failure of
// those checks burns the attempt but leaves descriptor ownership with caller.
// Only a separately approved native role host may call this entry point. A
// clean lifecycle return is not enrollment, transaction approval or key release.
func (r *ExecutionRegistryRole) Serve(ctx context.Context, descriptor int, peer channel.RegistryBridgePeer) error {
	if r == nil || r.registry == nil || r.approval == nil || !r.used.CompareAndSwap(false, true) {
		return channel.ErrDenied
	}
	if !r.startAllowed(descriptor, peer) {
		return channel.ErrDenied
	}
	return ServeExecutionRegistryIPC(ctx, descriptor, peer, r.registry, r.approval)
}

func (r *ExecutionRegistryRole) startAllowed(descriptor int, peer channel.RegistryBridgePeer) bool {
	if r.processSandbox != nil && r.processSandbox.Check() != nil {
		return false
	}
	if r.postExec != nil && r.postExec.Check() != nil {
		return false
	}
	return r.bootstrap == nil || (descriptor == 3 && bootstrapStillCurrent(r.bootstrap) && peer == r.bootstrap.peer)
}
