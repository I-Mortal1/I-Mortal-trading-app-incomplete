//go:build !linux || android

package teechannel

import "context"

// No local backend is inferred from successful platform compilation.
func ServeRegistryBridge(context.Context, int, RegistryBridgePeer, *RegistryTransport, RegistryBridgeAuthority) error {
	return ErrDenied
}
