package teechannel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
)

type NativeHandoffPeer struct {
	ActorPID   int32
	ActorUID   uint32
	CreatorPID int32
	CreatorUID uint32
}
type NativeHandoffScope struct {
	Grant      [32]byte
	InfoDigest [32]byte
}

// AuthorizeHandoff must independently verify the measured worker/process,
// current session and exact one-use staging grant. No payload/hash is supplied.
type NativeHandoffAuthority interface {
	AuthorizeHandoff(context.Context, ServerChannelInfo, NativeHandoffPeer, NativeHandoffScope, uint32, byte) error
}

// I_Mortal: the handoff owns its typed session even when descriptor/platform
// admission fails. ServerSession.Close is idempotent and retires the transport
// without a TLS close-alert exchange. This grants no descriptor or key authority.
func retireNativeHandoffSession(session *ServerSession) {
	if session != nil {
		_ = session.Close()
	}
}

func nativeHandoffInfo(info ServerChannelInfo) ([]byte, error) {
	profile := byte(0)
	switch info.Binding.Profile {
	case Profile:
		profile = 2
	case P384Profile:
		profile = 3
	case P384CreationProfile:
		profile = 4
	default:
		return nil, ErrDenied
	}
	if info.Session == [32]byte{} {
		return nil, ErrDenied
	}
	body := make([]byte, 234)
	binary.BigEndian.PutUint16(body, info.Version)
	body[2] = profile
	binary.BigEndian.PutUint32(body[4:8], info.Binding.Handle)
	offset := 8
	for _, value := range [][]byte{info.Binding.SPKI[:], info.Binding.Name[:], info.Binding.Policy[:], info.Binding.Workload[:], info.Binding.Bootstrap[:], info.Peer[:], info.Session[:]} {
		copy(body[offset:], value)
		offset += len(value)
	}
	return body, nil
}

// Digest of public enrolled metadata only; never of credential bytes.
func NativeHandoffInfoDigest(info ServerChannelInfo) ([32]byte, error) {
	body, err := nativeHandoffInfo(info)
	if err != nil {
		return [32]byte{}, ErrDenied
	}
	return sha256.Sum256(body), nil
}
