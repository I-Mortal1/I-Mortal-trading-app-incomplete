//go:build !linux || android

package bridgeauthority

import (
	"context"
	channel "imortal.local/tee-channel"
)

// The sealed descriptor is internal to the shared Linux VM backend. No client
// operating system is considered accepted by compiling this fail-closed stub.
func readExecutionRegistryBootstrap(context.Context, int, ExecutionRegistryBootstrapScope) (*ExecutionRegistryBootstrap, error) {
	return nil, channel.ErrDenied
}

func bootstrapStillCurrent(*ExecutionRegistryBootstrap) bool { return false }
