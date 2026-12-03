//go:build !linux || android

package teechannel

import (
	"context"
	"io"
)

func newWithTPMDevice(context.Context, Binding, Authority, int, TPMDeviceIdentity, TPMDeviceAuthority) (*Signer, io.Closer, error) {
	return nil, nil, ErrDenied
}
