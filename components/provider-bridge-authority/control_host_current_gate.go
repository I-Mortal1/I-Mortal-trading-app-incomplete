package bridgeauthority

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	channel "imortal.local/tee-channel"
	"sync"
	"time"
)

// ControlHostCurrentGate composes static policy, replay reservation and two fresh
// signed CURRENT decisions. Trusted authority backend only; no listener, signer,
// shell/filesystem/key API or model-selected callbacks. Independently verified
// expectations and enrolled currentness authority MUST be supplied externally.
type ControlHostCurrentGate struct {
	mu      sync.Mutex
	used    bool
	policy  ControlHostExactPolicy
	replay  *ControlHostReplayGate
	current *SignedControlHostApproval
	binding channel.Binding
	peer    channel.RegistryBridgePeer
	claim   ControlHostAdmission
}

func NewControlHostCurrentGate(expected ControlHostAdmission, binding channel.Binding, peer channel.RegistryBridgePeer, operation uint32, decisionAuthority [32]byte, current *SignedControlHostApproval, burner ControlHostNonceBurner) (*ControlHostCurrentGate, error) {
	// Retirement/cleanup must not be suppressed by revocation: this gate is for
	// new/current grants ONLY. Existing unconditional retirement paths unchanged.
	if operation != ControlHostEnroll && operation != ControlHostCurrent {
		return nil, channel.ErrDenied
	}
	if current == nil || current.key == nil || current.clock == nil || current.transport == nil || current.binding != binding {
		return nil, channel.ErrDenied
	}
	der, e := x509.MarshalPKIXPublicKey(current.key)
	if e != nil {
		return nil, channel.ErrDenied
	}
	if decisionAuthority == sha256.Sum256(der) || decisionAuthority == binding.SPKI {
		return nil, channel.ErrDenied
	}
	policy, e := NewControlHostExactPolicy(expected, bindingHash(binding), peer, current.epoch, operation)
	if e != nil {
		return nil, channel.ErrDenied
	}
	replay, e := NewControlHostReplayGate(policy, decisionAuthority, burner)
	if e != nil {
		return nil, channel.ErrDenied
	}
	return &ControlHostCurrentGate{policy: *policy, replay: replay, current: current, binding: binding, peer: peer, claim: expected}, nil
}

// Success is a checked reservation step, NOT permission to sign or production
// admission. Currentness is verified immediately before and after storage using
// distinct fresh client nonces and full admission digest. Final signing still
// needs its own atomic current-policy/version enforcement. Failure after burn
// never refunds the nonce; uncertain callbacks never reset/retry this instance.
// External guardian bounds stalled trusted storage/clock/transport implementations.
func (g *ControlHostCurrentGate) CheckAndReserve(ctx context.Context, claim, request []byte) (result error) {
	if g == nil {
		return channel.ErrDenied
	}
	if !g.mu.TryLock() {
		return channel.ErrDenied
	}
	if g.used {
		g.mu.Unlock()
		return channel.ErrDenied
	}
	g.used = true
	g.mu.Unlock()
	result = channel.ErrDenied
	defer func() {
		if recover() != nil {
			result = channel.ErrDenied
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return result
	}
	d, ok := ctx.Deadline()
	if !ok || time.Until(d) <= 0 || time.Until(d) > 5*time.Second {
		return result
	}
	if len(claim) != 448 || len(request) != 132 {
		return result
	}
	var c [448]byte
	var r [132]byte
	copy(c[:], claim)
	copy(r[:], request)
	if g.policy.Match(c[:], r[:]) != nil {
		return result
	}
	check := func() error {
		if !networkDeadlineCurrent(ctx, d) {
			return channel.ErrDenied
		}
		return g.current.AuthorizeMeasuredControlHost(ctx, g.binding, g.peer, g.claim, ControlHostCurrent)
	}
	if check() != nil || !networkDeadlineCurrent(ctx, d) {
		return result
	}
	if g.replay.CheckAndBurn(ctx, c[:], r[:]) != nil || !networkDeadlineCurrent(ctx, d) {
		return result
	}
	if check() != nil || !networkDeadlineCurrent(ctx, d) {
		return result
	}
	return nil
}
