package bridgeauthority

import (
	"context"
	"crypto/sha256"
	channel "imortal.local/tee-channel"
	"sync"
	"time"
)

// ControlHostNonceBurner is a trusted authority storage port, never an app/model
// tool. Implementation MUST atomically commit insert-if-absent before success,
// reject an existing key EVEN for an identical request, survive restart/failover,
// prohibit deletion/expiry reuse and preserve burns across uncertain outcomes.
// A process map or ordinary cache does not satisfy this contract. No production
// implementation is supplied here. requestDigest is public reconciliation data.
type ControlHostNonceBurner interface {
	BurnControlHostNonce(context.Context, [32]byte, [32]byte) error
}

// One attempt only, not an issuer/signing API. No default burner, paths, keys,
// shell, callbacks selected by model/wire data or accepting storage fallback.
type ControlHostReplayGate struct {
	mu        sync.Mutex
	used      bool
	policy    ControlHostExactPolicy
	authority [32]byte
	burner    ControlHostNonceBurner
}

func NewControlHostReplayGate(policy *ControlHostExactPolicy, authority [32]byte, burner ControlHostNonceBurner) (*ControlHostReplayGate, error) {
	if policy == nil || !policy.valid || authority == ([32]byte{}) || burner == nil {
		return nil, channel.ErrDenied
	}
	return &ControlHostReplayGate{policy: *policy, authority: authority, burner: burner}, nil
}

// CheckAndBurn verifies exact static policy then calls the mandatory durable
// port ONCE. Success is replay reservation only, NOT independent attestation,
// revocation/currentness or permission to sign. Caller must authenticate the
// authority identity/evidence and recheck currentness before any decision.
// Any failure/timeout is DENY/uncertain; no refund, reset or retry on this gate.
// Storage must honor cancellation; external containment bounds a stuck port.
func (g *ControlHostReplayGate) CheckAndBurn(ctx context.Context, claim, request []byte) (result error) {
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
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return result
	}
	if g.policy.Match(claim, request) != nil {
		return result
	}
	// Copy before crossing the storage port. The global authority+nonce key is
	// intentionally independent of request, operation, epoch and process identity:
	// changing those fields must never turn a consumed nonce into a fresh key.
	var nonce [32]byte
	copy(nonce[:], request[100:132])
	data := append([]byte("I-MORTAL:CONTROL-HOST-NONCE-BURN:V1\x00"), g.authority[:]...)
	data = append(data, nonce[:]...)
	key := sha256.Sum256(data)
	digest := sha256.Sum256(request)
	if !networkDeadlineCurrent(ctx, deadline) {
		return result
	}
	if g.burner.BurnControlHostNonce(ctx, key, digest) != nil || !networkDeadlineCurrent(ctx, deadline) {
		return result
	}
	return nil
}
