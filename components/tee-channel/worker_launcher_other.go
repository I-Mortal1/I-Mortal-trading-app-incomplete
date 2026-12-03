//go:build !linux || android

package teechannel

import (
	"context"
	"os"
)

func VerifyNativeWorkerLauncher(_ context.Context, image *os.File, _ [32]byte) error {
	if image != nil {
		_ = image.Close()
	}
	return ErrDenied
}

func ConsumeNativeWorkerBootstrap(_ context.Context, barrier, image *os.File, _ int, _ NativeHandoffScope, _ [32]byte) (NativeWorkerBootstrap, error) {
	if barrier != nil {
		_ = barrier.Close()
	}
	if image != nil {
		_ = image.Close()
	}
	return NativeWorkerBootstrap{}, ErrDenied
}
