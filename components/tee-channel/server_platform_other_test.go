//go:build !linux || android

package teechannel

import (
	"context"
	"testing"
)

// I_Mortal client platforms must not inherit the Linux server's TPM/Unix
// transports. These calls contain no key material and open no device or socket.
func TestNativeServerBackendsUnavailableOnClients(t *testing.T) {
	ctx := context.Background()
	if platformBackend() != nil {
		t.Fatal("client selected a local Linux TPM backend")
	}
	if ServeNativeHandoff(ctx, -1, NativeHandoffPeer{}, NativeHandoffScope{}, nil, nil) != ErrDenied {
		t.Fatal("client admitted a local native handoff")
	}
	if ServeRegistryBridge(ctx, -1, RegistryBridgePeer{}, nil, nil) != ErrDenied {
		t.Fatal("client admitted a local registry bridge")
	}
	if ServeProviderAdmissionBridge(ctx, -1, RegistryBridgePeer{}, nil, nil) != ErrDenied {
		t.Fatal("client admitted a local provider bridge")
	}
	signer, closer, err := newWithTPMDevice(ctx, Binding{}, nil, -1, TPMDeviceIdentity{}, nil)
	if signer != nil || closer != nil || err != ErrDenied {
		t.Fatal("client admitted a local server TPM device")
	}
}
