//go:build !linux || android

package teechannel

import "context"

// No native descriptor backend is inferred from a library crossbuild.
func ServeProviderAdmissionBridge(context.Context, int, RegistryBridgePeer, *ProviderAdmissionTransport, ProviderBridgeAuthority) error {
	return ErrDenied
}
