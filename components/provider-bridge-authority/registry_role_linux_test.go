//go:build linux && !android

package bridgeauthority

import (
	"context"
	"encoding/hex"
	channel "imortal.local/tee-channel"
	"sync/atomic"
	"testing"
	"time"
)

func executionRoleFixture(t *testing.T) (ExecutionRegistryRoleConfig, *countedSigner) {
	t.Helper()
	registry, signer := registryFixture(t, "unused")
	approval, key, pin := signedExecutionIPCFixtureInputs(t, registry.Network, false)
	clock := registry.Network.Clock
	registry.Network.Clock = nil
	approval.Clock = nil
	return ExecutionRegistryRoleConfig{Registry: registry, ApprovalNetwork: approval, ApprovalKey: key, ApprovalSPKI: pin, ApprovalEpoch: 7, Clock: clock}, signer
}
func TestExecutionRegistryRoleCompositionIsSideEffectFree(t *testing.T) {
	config, signer := executionRoleFixture(t)
	var callbacks atomic.Int32
	config.Clock = clockFunc(func(context.Context) (time.Time, error) { callbacks.Add(1); return now, nil })
	checkPeer := peerFunc(func(context.Context, channel.Binding, [32]byte) error { callbacks.Add(1); return nil })
	config.Registry.Network.Peers = checkPeer
	config.ApprovalNetwork.Peers = checkPeer
	role, err := newExecutionRegistryRole(config, signer)
	if err != nil || role == nil || signer.count.Load() != 0 || callbacks.Load() != 0 {
		t.Fatal("role assembly attempted private/network work or failed")
	}
	if role.registry.network.binding != role.approval.binding {
		t.Fatal("role channel identities differ")
	}
	if _, err := NewExecutionRegistryRole(config); err != channel.ErrDenied {
		t.Fatal("public role accepted software or missing TPM signer")
	}
}
func TestExecutionRegistryRoleRejectsMixedConfiguration(t *testing.T) {
	cases := map[string]func(*ExecutionRegistryRoleConfig){
		"binding":       func(c *ExecutionRegistryRoleConfig) { c.ApprovalNetwork.Binding.Workload[0] ^= 1 },
		"same-endpoint": func(c *ExecutionRegistryRoleConfig) { c.ApprovalNetwork.Address = c.Registry.Network.Address },
		"same-certificate-pin": func(c *ExecutionRegistryRoleConfig) {
			c.ApprovalNetwork.ServerCertificate = c.Registry.Network.ServerCertificate
		},
		"execution-key-as-approver": func(c *ExecutionRegistryRoleConfig) {
			c.Registry.KeyFingerprint = hex.EncodeToString(c.ApprovalSPKI[:])
		},
		"registry-shadow-clock": func(c *ExecutionRegistryRoleConfig) { c.Registry.Network.Clock = c.Clock },
		"approval-shadow-clock": func(c *ExecutionRegistryRoleConfig) { c.ApprovalNetwork.Clock = c.Clock },
		"missing-clock":         func(c *ExecutionRegistryRoleConfig) { c.Clock = nil },
		"missing-key":           func(c *ExecutionRegistryRoleConfig) { c.ApprovalKey = nil },
		"missing-epoch":         func(c *ExecutionRegistryRoleConfig) { c.ApprovalEpoch = 0 },
		"wrong-public-pin":      func(c *ExecutionRegistryRoleConfig) { c.ApprovalSPKI[0] ^= 1 },
		"invalid-account":       func(c *ExecutionRegistryRoleConfig) { c.Registry.Account = "wrong" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			config, signer := executionRoleFixture(t)
			change(&config)
			if _, err := newExecutionRegistryRole(config, signer); err != channel.ErrDenied {
				t.Fatal("mixed/unaccepted configuration composed")
			}
			if signer.count.Load() != 0 {
				t.Fatal("denied configuration touched private signer")
			}
		})
	}
}
func TestExecutionRegistryRoleAttemptCannotBeReused(t *testing.T) {
	config, signer := executionRoleFixture(t)
	role, err := newExecutionRegistryRole(config, signer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if role.Serve(ctx, -1, peer) != channel.ErrDenied || !role.used.Load() {
		t.Fatal("invalid attempt was not burned")
	}
	if role.Serve(ctx, -1, peer) != channel.ErrDenied || signer.count.Load() != 0 {
		t.Fatal("consumed role retried work")
	}
}
