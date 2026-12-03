package teechannel

import (
	"context"
	"time"
)

// Public launch parameters only. Args must contain no credential or private key.
// The authority approves the exact launcher, arguments, immutable dependency
// image and sandbox; executable hashing alone is not workload attestation.
type NativeWorkerLaunch struct {
	Executable       string
	ExecutableSHA256 [32]byte
	Args             []string
	Directory        string
	Timeout          time.Duration
}

// No implementation or accepting default is supplied. Before releasing the
// bootstrap barrier the enrolled launcher must do nothing except wait on fd 4.
// Authorities must honor context cancellation; each handoff operation continues
// to require independent measured-process/session/grant authorization.
type NativeWorkerAuthority interface {
	NativeHandoffAuthority
	AuthorizeWorkerLaunch(context.Context, ServerChannelInfo, NativeHandoffScope, NativeWorkerLaunch) error
	AuthorizeWorkerStarted(context.Context, ServerChannelInfo, NativeHandoffPeer, NativeHandoffScope, NativeWorkerLaunch) error
}
