package bridgeauthority

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	channel "imortal.local/tee-channel"
	"sync/atomic"
	"time"
)

// Pins and trusted-time snapshot MUST come from independently accepted native
// policy, never from the handoff file itself. This type contains no credentials.
type ExecutionRegistryBootstrapScope struct {
	DeviceIdentity                                                                            channel.TPMDeviceIdentity
	FileDigest, ConfigurationDigest, BindingDigest, ExecutableDigest, SupervisorDigest, Nonce [32]byte
	Epoch                                                                                     uint64
	Peer                                                                                      channel.RegistryBridgePeer
	Now                                                                                       time.Time
}
type ExecutionRegistryBootstrap struct {
	deviceIdentity                                        channel.TPMDeviceIdentity
	materialized                                          *atomic.Bool
	until                                                 time.Time
	rolePID                                               int
	roleUID                                               int
	configuration, binding, executable, supervisor, nonce [32]byte
	epoch                                                 uint64
	peer                                                  channel.RegistryBridgePeer
}

func (b *ExecutionRegistryBootstrap) Peer() channel.RegistryBridgePeer {
	if b == nil {
		return channel.RegistryBridgePeer{}
	}
	return b.peer
}
func (b *ExecutionRegistryBootstrap) ConfigurationDigest() [32]byte {
	if b == nil {
		return [32]byte{}
	}
	return b.configuration
}
func (b *ExecutionRegistryBootstrap) Nonce() [32]byte {
	if b == nil {
		return [32]byte{}
	}
	return b.nonce
}

var executionBootstrapAttempt atomic.Bool

// ReadExecutionRegistryBootstrap takes ownership of ABI fd4 on its first call.
// A repeat denies before taking another descriptor. It grants NO runtime/key
// authority: native policy materialization, durable admission and post-exec guard
// still need acceptance before TPM, credentials or network initialization.
func ReadExecutionRegistryBootstrap(ctx context.Context, s ExecutionRegistryBootstrapScope) (*ExecutionRegistryBootstrap, error) {
	if !executionBootstrapAttempt.CompareAndSwap(false, true) {
		return nil, channel.ErrDenied
	}
	return readExecutionRegistryBootstrap(ctx, 4, s)
}

type executionBootstrapWire struct {
	Protocol      string `json:"protocol"`
	Role          string `json:"role"`
	Configuration string `json:"configuration_digest"`
	Binding       string `json:"channel_binding_digest"`
	Executable    string `json:"executable_digest"`
	Supervisor    string `json:"supervisor_digest"`
	Nonce         string `json:"nonce"`
	Epoch         uint64 `json:"policy_epoch"`
	RolePID       int32  `json:"role_pid"`
	RoleUID       uint32 `json:"role_uid"`
	ActorPID      int32  `json:"actor_pid"`
	ActorUID      uint32 `json:"actor_uid"`
	CreatorPID    int32  `json:"creator_pid"`
	CreatorUID    uint32 `json:"creator_uid"`
	Issued        int64  `json:"issued_at"`
	Expires       int64  `json:"expires_at"`
}

func bootstrapHex(value [32]byte) string { return hex.EncodeToString(value[:]) }

// DeviceIdentity is public metadata, not device admission or a signing capability.
func (b *ExecutionRegistryBootstrap) DeviceIdentity() channel.TPMDeviceIdentity {
	if b == nil {
		return channel.TPMDeviceIdentity{}
	}
	return b.deviceIdentity
}

const executionDeviceCapsuleMagic = "IMRTDEV1"

func executionDeviceCapsuleBody(raw []byte, expected channel.TPMDeviceIdentity) ([]byte, error) {
	framed := len(raw) >= 8 && bytes.Equal(raw[:8], []byte(executionDeviceCapsuleMagic))
	if expected == (channel.TPMDeviceIdentity{}) {
		if framed {
			return nil, channel.ErrDenied
		}
		return raw, nil
	}
	if expected.ObjectDevice == 0 || expected.Inode == 0 || expected.DeviceNumber == 0 || !framed || len(raw) <= 32 {
		return nil, channel.ErrDenied
	}
	got := channel.TPMDeviceIdentity{ObjectDevice: binary.BigEndian.Uint64(raw[8:16]), Inode: binary.BigEndian.Uint64(raw[16:24]), DeviceNumber: binary.BigEndian.Uint64(raw[24:32])}
	if got != expected {
		return nil, channel.ErrDenied
	}
	return raw[32:], nil
}
