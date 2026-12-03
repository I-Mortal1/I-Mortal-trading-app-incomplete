// Canonical PUBLIC measured-admission claim; not an issuer or attestation source.
package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	channel "imortal.local/tee-channel"
)

// All fields must be independently verified actual runtime/kernel/policy facts.
// Neither decoding this object nor hashing it establishes those facts or approval.
// It exposes no paths, credentials, key bytes, callbacks or activating defaults.
type ControlHostAdmission struct {
	Role, UID, GID, ActorPID, CreatorPID, CreatorUID                                                                                uint32
	RootDevice, RootInode                                                                                                           uint64
	Namespaces                                                                                                                      [6]uint64
	ProcessStartTicks                                                                                                               uint64
	BootID, ImageManifest, NativeELF, Configuration, PolicyBinding, CompiledPorts, ChannelBinding, AuthorityPolicy, Claim, Guardian [32]byte
	Epoch                                                                                                                           uint64
	TotalMS, StartupMS                                                                                                              uint32
}

func EncodeControlHostAdmission(a ControlHostAdmission, binding [32]byte, p channel.RegistryBridgePeer, epoch uint64) ([448]byte, error) {
	var out [448]byte
	if a.Role != 3 || a.UID == 0 || a.GID == 0 || a.ActorPID == 0 || a.ActorPID > 0x7fffffff || a.CreatorPID == 0 || a.CreatorPID > 0x7fffffff || a.ActorPID == a.CreatorPID || a.CreatorUID == 0 || a.RootDevice == 0 || a.RootInode == 0 || a.ProcessStartTicks == 0 || a.ProcessStartTicks >= 1<<63 || a.Epoch == 0 || a.Epoch >= 1<<63 || a.StartupMS < 250 || a.TotalMS > 15000 || a.StartupMS > a.TotalMS || a.ActorPID != uint32(p.ActorPID) || a.UID != p.ActorUID || a.CreatorPID != uint32(p.CreatorPID) || a.CreatorUID != p.CreatorUID || a.ChannelBinding != binding || a.Epoch != epoch {
		return out, channel.ErrDenied
	}
	digests := [][32]byte{a.BootID, a.ImageManifest, a.NativeELF, a.Configuration, a.PolicyBinding, a.CompiledPorts, a.ChannelBinding, a.AuthorityPolicy, a.Claim, a.Guardian}
	for _, h := range digests {
		if h == ([32]byte{}) {
			return out, channel.ErrDenied
		}
	}
	for _, n := range a.Namespaces {
		if n == 0 {
			return out, channel.ErrDenied
		}
	}
	copy(out[:8], "IMHD0001")
	words := []uint32{a.Role, a.UID, a.GID, a.ActorPID, a.CreatorPID, a.CreatorUID}
	for i, v := range words {
		binary.BigEndian.PutUint32(out[8+i*4:], v)
	}
	binary.BigEndian.PutUint64(out[32:40], a.RootDevice)
	binary.BigEndian.PutUint64(out[40:48], a.RootInode)
	for i, n := range a.Namespaces {
		binary.BigEndian.PutUint64(out[48+i*8:], n)
	}
	binary.BigEndian.PutUint64(out[96:104], a.ProcessStartTicks)
	for i, h := range digests {
		copy(out[104+i*32:], h[:])
	}
	binary.BigEndian.PutUint64(out[424:432], a.Epoch)
	binary.BigEndian.PutUint32(out[432:436], a.TotalMS)
	binary.BigEndian.PutUint32(out[436:440], a.StartupMS)
	return out, nil
}
func DecodeControlHostAdmission(wire []byte, binding [32]byte, p channel.RegistryBridgePeer, epoch uint64) (ControlHostAdmission, error) {
	var zero ControlHostAdmission
	if len(wire) != 448 || string(wire[:8]) != "IMHD0001" || !bytes.Equal(wire[440:], make([]byte, 8)) {
		return zero, channel.ErrDenied
	}
	a := ControlHostAdmission{Role: binary.BigEndian.Uint32(wire[8:12]), UID: binary.BigEndian.Uint32(wire[12:16]), GID: binary.BigEndian.Uint32(wire[16:20]), ActorPID: binary.BigEndian.Uint32(wire[20:24]), CreatorPID: binary.BigEndian.Uint32(wire[24:28]), CreatorUID: binary.BigEndian.Uint32(wire[28:32]), RootDevice: binary.BigEndian.Uint64(wire[32:40]), RootInode: binary.BigEndian.Uint64(wire[40:48]), ProcessStartTicks: binary.BigEndian.Uint64(wire[96:104]), Epoch: binary.BigEndian.Uint64(wire[424:432]), TotalMS: binary.BigEndian.Uint32(wire[432:436]), StartupMS: binary.BigEndian.Uint32(wire[436:440])}
	for i := range a.Namespaces {
		a.Namespaces[i] = binary.BigEndian.Uint64(wire[48+i*8:])
	}
	dest := []*[32]byte{&a.BootID, &a.ImageManifest, &a.NativeELF, &a.Configuration, &a.PolicyBinding, &a.CompiledPorts, &a.ChannelBinding, &a.AuthorityPolicy, &a.Claim, &a.Guardian}
	for i, h := range dest {
		copy(h[:], wire[104+i*32:104+(i+1)*32])
	}
	encoded, err := EncodeControlHostAdmission(a, binding, p, epoch)
	if err != nil || !bytes.Equal(encoded[:], wire) {
		return zero, channel.ErrDenied
	}
	return a, nil
}
func ControlHostAdmissionDigest(a ControlHostAdmission, binding [32]byte, p channel.RegistryBridgePeer, epoch uint64) ([32]byte, error) {
	wire, err := EncodeControlHostAdmission(a, binding, p, epoch)
	if err != nil {
		return [32]byte{}, channel.ErrDenied
	}
	data := append([]byte("I-MORTAL:NATIVE-CONTROL-ADMISSION:V1\x00"), wire[:]...)
	return sha256.Sum256(data), nil
}

// Internal trusted-factory use only. Actual facts/policy, nonce burning and
// independent issuer acceptance remain mandatory, not inferred from this claim.
func (a *SignedControlHostApproval) AuthorizeMeasuredControlHost(ctx context.Context, b channel.Binding, p channel.RegistryBridgePeer, claim ControlHostAdmission, operation uint32) error {
	if a == nil {
		return channel.ErrDenied
	}
	digest, err := ControlHostAdmissionDigest(claim, bindingHash(b), p, a.epoch)
	if err != nil {
		return channel.ErrDenied
	}
	return a.AuthorizeControlHost(ctx, b, p, digest, operation)
}
