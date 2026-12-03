//go:build !linux || android

package bridgeauthority

import (
	"context"
	channel "imortal.local/tee-channel"
)

// The inherited credential socket belongs to the Linux VM backend serving all
// five clients. Other backend hosts are unimplemented and fail closed.
func ServeExecutionRegistryIPC(context.Context, int, channel.RegistryBridgePeer, *RegistryNetworkExchange, ExecutionRegistryIPCApproval) error {
	return channel.ErrDenied
}
