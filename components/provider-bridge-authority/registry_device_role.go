package bridgeauthority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	channel "imortal.local/tee-channel"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// OwnedExecutionRegistryRole is a shared Linux-backend assembly candidate, not
// a production host/admission token. All fields and serving callbacks are private.
// Call Close if Serve is never started. First Serve retires the key on return.
type OwnedExecutionRegistryRole struct{ state *ownedRegistryDeviceState }
type ownedRegistryDeviceState struct {
	serve        func(context.Context, int, channel.RegistryBridgePeer) error
	key          io.Closer
	used, closed atomic.Bool
	once         sync.Once
	closeErr     error
}

func closeOwnedRegistryDeviceState(s *ownedRegistryDeviceState) error {
	if s == nil || s.key == nil {
		return channel.ErrDenied
	}
	s.closed.Store(true)
	s.once.Do(func() { s.closeErr = s.key.Close() })
	return s.closeErr
}
func (r *OwnedExecutionRegistryRole) Close() error {
	if r == nil {
		return channel.ErrDenied
	}
	return closeOwnedRegistryDeviceState(r.state)
}
func (r *OwnedExecutionRegistryRole) Serve(ctx context.Context, fd int, peer channel.RegistryBridgePeer) (err error) {
	if r == nil || r.state == nil {
		return channel.ErrDenied
	}
	s := r.state
	if s.serve == nil || s.key == nil || s.closed.Load() || !s.used.CompareAndSwap(false, true) {
		return channel.ErrDenied
	}
	defer func() {
		if closeOwnedRegistryDeviceState(s) != nil {
			err = channel.ErrDenied
		}
	}()
	return s.serve(ctx, fd, peer)
}

// Pure metadata preflight, NOT guard installation, admission or device ownership.
func registryDeviceInputsValid(ctx context.Context, b *ExecutionRegistryBootstrap, raw []byte, c ExecutionRegistryRoleCapabilities, fd int) bool {
	if ctx == nil || ctx.Err() != nil || b == nil || !bootstrapStillCurrent(b) || fd != 5 || c.Signer != nil || len(raw) == 0 || len(raw) > 65536 || sha256.Sum256(raw) != b.configuration || bindingHash(c.Binding) != b.binding {
		return false
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	id := b.DeviceIdentity()
	return ok && remaining > 0 && remaining <= 5*time.Second && id.ObjectDevice != 0 && id.Inode != 0 && id.DeviceNumber != 0
}
func ownRegistryDeviceRole(key io.Closer, assemble func() (*ExecutionRegistryRole, error)) (owned *OwnedExecutionRegistryRole, err error) {
	if key == nil {
		return nil, channel.ErrDenied
	}
	keep := false
	defer func() {
		if !keep {
			key.Close()
		}
		if recover() != nil {
			owned = nil
			err = channel.ErrDenied
		}
	}()
	if assemble == nil {
		return nil, channel.ErrDenied
	}
	role, err := assemble()
	if err != nil || role == nil {
		return nil, channel.ErrDenied
	}
	owned = &OwnedExecutionRegistryRole{state: &ownedRegistryDeviceState{serve: role.Serve, key: key}}
	keep = true
	return owned, nil
}

// Inspection key contains ONLY certificate public material. It cannot sign and
// is never returned or installed in a runtime role; actual assembly remains strict.
type registryInspectionPublicKey struct{ public crypto.PublicKey }

func (s registryInspectionPublicKey) Public() crypto.PublicKey { return s.public }
func (registryInspectionPublicKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, channel.ErrDenied
}
func inspectRegistryDevicePolicy(ctx context.Context, b *ExecutionRegistryBootstrap, raw []byte, c ExecutionRegistryRoleCapabilities) error {
	if b == nil || len(raw) == 0 || len(raw) > 65536 || c.Signer != nil {
		return channel.ErrDenied
	}
	var policy executionRegistryPublicPolicy
	if json.Unmarshal(raw, &policy) != nil || len(policy.Certificates) < 1 || len(policy.Certificates) > 4 {
		return channel.ErrDenied
	}
	der, err := publicPolicyDER(policy.Certificates[0], 16384)
	if err != nil {
		return channel.ErrDenied
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return channel.ErrDenied
	}
	// Validate the exact original policy with its public key, without any device
	// capability. This private projection cannot authorize the real device path.
	snapshot := *b
	snapshot.deviceIdentity = channel.TPMDeviceIdentity{}
	snapshot.materialized = &atomic.Bool{}
	_, err = materializeExecutionRegistryRole(ctx, &snapshot, raw, c, registryInspectionPublicKey{public: leaf.PublicKey})
	return err
}

// NewExecutionRegistryRoleWithInheritedDevice requires an already verified
// bootstrap and active post-exec/process guards supplied by the admitted host.
// It burns the bootstrap attempt even on preflight failure. Before device-factory
// invocation the caller retains fd5; after invocation the TPM factory owns it on
// success AND denial. No pre-supplied signer or software fallback is accepted.
// This installs no guards/services and is not an executable or startup approval.
func NewExecutionRegistryRoleWithInheritedDevice(ctx context.Context, b *ExecutionRegistryBootstrap, raw []byte, c ExecutionRegistryRoleCapabilities, fd int, channelAuthority channel.Authority, deviceAuthority channel.TPMDeviceAuthority) (*OwnedExecutionRegistryRole, error) {
	if b == nil || b.materialized == nil || !b.materialized.CompareAndSwap(false, true) {
		return nil, channel.ErrDenied
	}
	if len(raw) == 0 || len(raw) > 65536 {
		return nil, channel.ErrDenied
	}
	raw = bytes.Clone(raw)
	if !registryDeviceInputsValid(ctx, b, raw, c, fd) || channelAuthority == nil || deviceAuthority == nil || c.PostExec == nil || c.PostExec.Check() != nil || c.ProcessSandbox == nil || c.ProcessSandbox.guard != c.PostExec || c.ProcessSandbox.Check() != nil {
		return nil, channel.ErrDenied
	}
	if inspectRegistryDevicePolicy(ctx, b, raw, c) != nil {
		return nil, channel.ErrDenied
	}
	signer, key, err := channel.NewWithTPMDevice(ctx, c.Binding, channelAuthority, fd, b.DeviceIdentity(), deviceAuthority)
	if err != nil {
		return nil, channel.ErrDenied
	}
	c.Signer = signer
	// The original shared attempt is already burned. This private copy is used
	// once by the strict materializer and cannot be recovered by the caller.
	snapshot := *b
	snapshot.materialized = &atomic.Bool{}
	return ownRegistryDeviceRole(key, func() (*ExecutionRegistryRole, error) {
		return NewExecutionRegistryRoleFromBootstrap(ctx, &snapshot, raw, c)
	})
}
