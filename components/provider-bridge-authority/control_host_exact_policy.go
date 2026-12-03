package bridgeauthority

import (
	"bytes"
	"encoding/binary"
	channel "imortal.local/tee-channel"
)

// ControlHostExactPolicy is a public, immutable exact-match policy primitive,
// NOT an authority issuer or attestation verifier. The constructor expectation
// MUST come from independently verified current runtime/release evidence, never
// from the same caller claim/request. No listener, signer, keys, callbacks,
// filesystem, environment or shell capability is supplied.
type ControlHostExactPolicy struct {
	valid  bool
	claim  [448]byte
	prefix [100]byte
}

// Construct only after independent evidence verification. One explicit operation
// per policy; no wildcard identities, optional fields, or accepting zero policy.
// Input arrays/structs are copied. Deployment/currentness/nonce burning remain
// external mandatory gates, and must be rechecked before any decision signature.
func NewControlHostExactPolicy(expected ControlHostAdmission, binding [32]byte, peer channel.RegistryBridgePeer, epoch uint64, operation uint32) (*ControlHostExactPolicy, error) {
	if operation < ControlHostEnroll || operation > ControlHostRetire {
		return nil, channel.ErrDenied
	}
	wire, err := EncodeControlHostAdmission(expected, binding, peer, epoch)
	if err != nil {
		return nil, channel.ErrDenied
	}
	digest, err := ControlHostAdmissionDigest(expected, binding, peer, epoch)
	if err != nil {
		return nil, channel.ErrDenied
	}
	p := &ControlHostExactPolicy{valid: true, claim: wire}
	copy(p.prefix[:8], "IMHCQ001")
	binary.BigEndian.PutUint64(p.prefix[8:16], epoch)
	binary.BigEndian.PutUint32(p.prefix[16:20], operation)
	copy(p.prefix[20:52], binding[:])
	binary.BigEndian.PutUint32(p.prefix[52:56], expected.ActorPID)
	binary.BigEndian.PutUint32(p.prefix[56:60], expected.UID)
	binary.BigEndian.PutUint32(p.prefix[60:64], expected.CreatorPID)
	binary.BigEndian.PutUint32(p.prefix[64:68], expected.CreatorUID)
	copy(p.prefix[68:100], digest[:])
	return p, nil
}

// Match requires the full canonical claim AND matching scoped request. A caller
// digest alone is insufficient. Success is static equality only: it does NOT
// authenticate evidence/transport, prove currentness, consume a nonce, authorize
// signing, or grant production admission. Repeated nonces deliberately require
// a separate durable burn/reservation authority; do not use this as that service.
func (p *ControlHostExactPolicy) Match(claim, request []byte) error {
	if p == nil || !p.valid || len(claim) != 448 || len(request) != 132 || !bytes.Equal(claim, p.claim[:]) || !bytes.Equal(request[:100], p.prefix[:]) || bytes.Equal(request[100:], make([]byte, 32)) {
		return channel.ErrDenied
	}
	return nil
}
