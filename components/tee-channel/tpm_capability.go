package teechannel

import (
	"context"
	"io"
	"sync/atomic"
)

// Public kernel-object pins, supplied by independent device admission. Observing
// these locally does not enroll a TPM or approve the measured host.
type TPMDeviceIdentity struct{ ObjectDevice, Inode, DeviceNumber uint64 }
type TPMDeviceAuthority interface {
	AuthorizeTPMDevice(context.Context, Binding, TPMDeviceIdentity) error
}

// On Linux, NewWithTPMDevice consumes descriptor >=5 on success AND denial.
// Unsupported backend operating systems deny without adopting a descriptor.
// The caller must
// transfer exclusive ownership and retain no aliases. Descriptors 0..4 are never
// consumed. The closer must retire the capability when its role exits. No path,
// environment, key export or software backend fallback is accepted here.
func NewWithTPMDevice(ctx context.Context, b Binding, a Authority, descriptor int, expected TPMDeviceIdentity, deviceAuthority TPMDeviceAuthority) (*Signer, io.Closer, error) {
	return newWithTPMDevice(ctx, b, a, descriptor, expected, deviceAuthority)
}

// Separate from the channel/peer/clock pool to avoid sharing all admission
// capacity with nested channel checks. Only copied public metadata crosses it.
const tpmDeviceApprovalCapacity = 32

var tpmDeviceApprovalSlots = make(chan struct{}, tpmDeviceApprovalCapacity)

func authorizeTPMDevice(ctx context.Context, a TPMDeviceAuthority, b Binding, id TPMDeviceIdentity) error {
	if a == nil {
		return ErrDenied
	}
	_, err := boundedCallbackCall(ctx, tpmDeviceApprovalSlots, func(bounded context.Context) (struct{}, error) {
		return struct{}{}, a.AuthorizeTPMDevice(bounded, b, id)
	})
	return err
}

// Only the inherited-device factory installs this association after construction.
// It is not an attestation token and has no public setter or software factory.
type signerTPMDeviceBinding struct {
	identity TPMDeviceIdentity
	retired  *atomic.Bool
	current  func(context.Context) error
}

// HasTPMDevice checks the immutable factory association without callbacks/I/O.
func (s *Signer) HasTPMDevice(b Binding, id TPMDeviceIdentity) bool {
	return s.ready() && s.binding == b && id.ObjectDevice != 0 && id.Inode != 0 && id.DeviceNumber != 0 && s.deviceBinding != nil && s.deviceBinding.identity == id && s.deviceBinding.retired != nil && !s.deviceBinding.retired.Load() && s.deviceBinding.current != nil
}

// CheckTPMDevice rechecks device and channel approval, with no TPM signing I/O.
// It does not establish measured-host or independent-authority acceptance.
func (s *Signer) CheckTPMDevice(ctx context.Context, b Binding, id TPMDeviceIdentity) error {
	if ctx == nil || ctx.Err() != nil || !s.HasTPMDevice(b, id) {
		return ErrDenied
	}
	if s.deviceBinding.current(ctx) != nil || s.current(ctx) != nil || ctx.Err() != nil || !s.HasTPMDevice(b, id) {
		return ErrDenied
	}
	return nil
}
