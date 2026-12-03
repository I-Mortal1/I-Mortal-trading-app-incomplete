//go:build linux && !android

package teechannel

import (
	"context"
	"io"
	"testing"
)

// I_Mortal no-device/no-key sentinels for every internal signing entry point.
func TestI_MortalBackendJITDeniesBeforeDevice(t *testing.T) {
	for _, operation := range []string{"rsa", "p384", "digest"} {
		t.Run(operation, func(t *testing.T) {
			calls := 0
			device := &deviceBackend{
				open: func() (io.ReadWriteCloser, error) { calls++; panic("I_Mortal device open touched") },
				acquire: func(context.Context) (io.ReadWriteCloser, error) {
					calls++
					panic("I_Mortal device acquisition touched")
				},
			}
			authorize := func() error { calls++; panic("I_Mortal signing authority touched") }
			var signature []byte
			var err error
			switch operation {
			case "rsa":
				signature, err = device.sign(nil, Binding{Profile: Profile}, [32]byte{}, authorize)
			case "p384":
				signature, err = device.signP384(nil, Binding{Profile: P384Profile}, make([]byte, 48), authorize)
			case "digest":
				signature, err = device.signDigest(nil, Binding{}, nil, authorize)
			}
			if err != ErrDenied || signature != nil || calls != 0 {
				t.Fatal("backend signing gate bypass or provider access")
			}
		})
	}
}

func TestI_MortalBackendJITDeniesNilBackend(t *testing.T) {
	var device *deviceBackend
	for _, operation := range []string{"rsa", "p384", "digest"} {
		t.Run(operation, func(t *testing.T) {
			var signature []byte
			var err error
			switch operation {
			case "rsa":
				signature, err = device.sign(nil, Binding{Profile: Profile}, [32]byte{}, nil)
			case "p384":
				signature, err = device.signP384(nil, Binding{Profile: P384Profile}, make([]byte, 48), nil)
			case "digest":
				signature, err = device.signDigest(nil, Binding{}, nil, nil)
			}
			if err != ErrDenied || signature != nil {
				t.Fatal("nil backend must reject before context or state access")
			}
		})
	}
}
