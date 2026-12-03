// Dedicated execution-registry IPC decisions; no accepting service or key loader.
// It supplies no accepting authority, listener, private key or trusted clock.
package bridgeauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"sync"
	"time"

	channel "imortal.local/tee-channel"
)

// Fixed public metadata only. The transport must authenticate its enrolled peer,
// enforce these framing bounds before allocation and honor cancellation. A
// transport's success, including a valid TLS connection, is never approval.
type ExecutionIPCApprovalTransport interface {
	ExchangeExecutionIPCApproval(context.Context, [132]byte) ([120]byte, error)
}

// Every field comes from independently verified current measured policy.
// Merely constructing this object does NOT enroll a key or approve deployment.
type ExecutionIPCApprovalConfig struct {
	Binding       channel.Binding
	Key           *ecdsa.PublicKey
	AuthoritySPKI [32]byte
	Epoch         uint64
	Clock         channel.Clock
	Transport     ExecutionIPCApprovalTransport
}

type SignedExecutionIPCApproval struct {
	binding   channel.Binding
	key       *ecdsa.PublicKey
	epoch     uint64
	clock     channel.Clock
	transport ExecutionIPCApprovalTransport
	clockMu   sync.Mutex
	latest    time.Time
}

var _ ExecutionRegistryIPCApproval = (*SignedExecutionIPCApproval)(nil)

func NewSignedExecutionIPCApproval(c ExecutionIPCApprovalConfig) (*SignedExecutionIPCApproval, error) {
	b := c.Binding
	if c.Key == nil || c.Key.Curve != elliptic.P256() || c.Key.X == nil || c.Key.Y == nil || !elliptic.P256().IsOnCurve(c.Key.X, c.Key.Y) || c.Epoch == 0 || c.Epoch >= 1<<63 || c.AuthoritySPKI == b.SPKI || c.Clock == nil || c.Transport == nil || c.AuthoritySPKI == ([32]byte{}) ||
		(b.Profile != channel.Profile && b.Profile != channel.P384Profile && b.Profile != channel.P384CreationProfile) || b.Handle < 0x81000000 || b.Handle > 0x81ffffff || b.SPKI == ([32]byte{}) || b.Name == ([34]byte{}) || b.Policy == ([32]byte{}) || b.Workload == ([32]byte{}) || b.Bootstrap == ([32]byte{}) {
		return nil, channel.ErrDenied
	}
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(c.Key.X), Y: new(big.Int).Set(c.Key.Y)}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || sha256.Sum256(der) != c.AuthoritySPKI {
		return nil, channel.ErrDenied
	}
	return &SignedExecutionIPCApproval{binding: b, key: key, epoch: c.Epoch, clock: c.Clock, transport: c.Transport}, nil
}

// AuthorizeExecutionRegistryIPC verifies a fresh signed decision, not a cached grant.
// Capacity is process-wide. A timed-out callback retains its slot until it exits;
// external process containment is still mandatory for a stuck implementation.
func (a *SignedExecutionIPCApproval) AuthorizeExecutionRegistryIPC(ctx context.Context, b channel.Binding, p channel.RegistryBridgePeer, digest [32]byte) error {
	if a == nil || a.key == nil || ctx == nil || ctx.Err() != nil || b != a.binding || digest == ([32]byte{}) || p.ActorPID <= 0 || p.CreatorPID <= 0 || p.ActorPID == p.CreatorPID || p.ActorUID == 0 || p.CreatorUID == 0 {
		return channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return channel.ErrDenied
	}
	select {
	case slots <- struct{}{}:
	default:
		return channel.ErrDenied
	}
	done := make(chan error, 1)
	go func() {
		result := channel.ErrDenied
		defer func() { _ = recover(); <-slots; done <- result }()
		if ctx.Err() == nil && a.verify(ctx, b, p, digest) == nil && ctx.Err() == nil {
			result = nil
		}
	}()
	select {
	case result := <-done:
		if result == nil && ctx.Err() == nil {
			return nil
		}
	case <-ctx.Done():
	}
	return channel.ErrDenied
}

func (a *SignedExecutionIPCApproval) verify(ctx context.Context, b channel.Binding, p channel.RegistryBridgePeer, digest [32]byte) error {
	before, err := a.clock.Now(ctx)
	if err != nil || ctx.Err() != nil || before.Unix() <= 0 || before.Unix() > 253402300799 {
		return channel.ErrDenied
	}
	a.clockMu.Lock()
	last := a.latest
	a.clockMu.Unlock()
	if !last.IsZero() && before.Before(last) {
		return channel.ErrDenied
	}
	var request [132]byte
	copy(request[:8], "IMERQ001")
	binary.BigEndian.PutUint64(request[8:16], a.epoch)
	binary.BigEndian.PutUint32(request[16:20], 3)
	bound := bindingHash(b)
	copy(request[20:52], bound[:])
	binary.BigEndian.PutUint32(request[52:56], uint32(p.ActorPID))
	binary.BigEndian.PutUint32(request[56:60], p.ActorUID)
	binary.BigEndian.PutUint32(request[60:64], uint32(p.CreatorPID))
	binary.BigEndian.PutUint32(request[64:68], p.CreatorUID)
	copy(request[68:100], digest[:])
	if _, err = rand.Read(request[100:]); err != nil {
		return channel.ErrDenied
	}
	response, err := a.transport.ExchangeExecutionIPCApproval(ctx, request)
	if err != nil || ctx.Err() != nil || string(response[:8]) != "IMERR001" {
		return channel.ErrDenied
	}
	expected := sha256.Sum256(request[:])
	var observed [32]byte
	copy(observed[:], response[8:40])
	if observed != expected {
		return channel.ErrDenied
	}
	signed := sha256.New()
	signed.Write([]byte("I-MORTAL:EXECUTION-REGISTRY-IPC-APPROVAL:V1\x00"))
	signed.Write(response[:56])
	hash := signed.Sum(nil)
	r := new(big.Int).SetBytes(response[56:88])
	s := new(big.Int).SetBytes(response[88:120])
	half := new(big.Int).Rsh(new(big.Int).Set(elliptic.P256().Params().N), 1)
	if r.Sign() <= 0 || s.Sign() <= 0 || s.Cmp(half) > 0 || !ecdsa.Verify(a.key, hash, r, s) {
		return channel.ErrDenied
	}
	issued := binary.BigEndian.Uint64(response[40:48])
	expires := binary.BigEndian.Uint64(response[48:56])
	if issued == 0 || expires <= issued || expires-issued > 15 || expires > 253402300799 {
		return channel.ErrDenied
	}
	after, err := a.clock.Now(ctx)
	if err != nil || ctx.Err() != nil || after.Before(before) || after.Sub(before) > 5*time.Second || after.Before(time.Unix(int64(issued), 0)) || !after.Before(time.Unix(int64(expires), 0)) || after.Sub(time.Unix(int64(issued), 0)) > 5*time.Second {
		return channel.ErrDenied
	}
	a.clockMu.Lock()
	defer a.clockMu.Unlock()
	if !a.latest.IsZero() && after.Before(a.latest) {
		return channel.ErrDenied
	}
	a.latest = after
	return nil
}
