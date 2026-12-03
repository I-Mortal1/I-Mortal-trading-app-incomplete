//go:build !linux || android

package teechannel

import (
	"context"
	"os"
	"testing"
)

func TestNativeWorkerLauncherUnavailable(t *testing.T) {
	barrier, writer, e := os.Pipe()
	if e != nil {
		t.Fatal("fixture pipe unavailable")
	}
	defer writer.Close()
	image, e := os.CreateTemp(t.TempDir(), "public-image-")
	if e != nil {
		t.Fatal("fixture image unavailable")
	}
	body, err := ConsumeNativeWorkerBootstrap(context.Background(), barrier, image, -1, NativeHandoffScope{}, [32]byte{})
	if err != ErrDenied || body != (NativeWorkerBootstrap{}) || barrier.Fd() != ^uintptr(0) || image.Fd() != ^uintptr(0) {
		t.Fatal("unsupported platform accepted or leaked bootstrap descriptors")
	}
	if VerifyNativeWorkerLauncher(context.Background(), nil, [32]byte{}) != ErrDenied {
		t.Fatal("unsupported platform accepted image")
	}
}
