//go:build !linux || android

package teechannel

import (
	"context"
	"os"
)

// Unsupported platforms consume the owned barrier but never read/admit it.
func ReadNativeWorkerBootstrap(_ context.Context, barrier *os.File, _ int, _ NativeHandoffScope) (NativeWorkerBootstrap, error) {
	if barrier != nil {
		_ = barrier.Close()
	}
	return NativeWorkerBootstrap{}, ErrDenied
}
