//go:build !linux || android

package teechannel

import (
	"context"
	"os"
	"testing"
)

func TestNativeWorkerBootstrapReaderUnavailable(t *testing.T) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal("fixture pipe unavailable")
	}
	defer w.Close()
	body, err := ReadNativeWorkerBootstrap(context.Background(), r, -1, NativeHandoffScope{})
	if err != ErrDenied || body != (NativeWorkerBootstrap{}) {
		t.Fatal("unsupported platform admitted bootstrap")
	}
	// Closed File.Fd is portable; Stat's error normalization differs by OS.
	if r.Fd() != ^uintptr(0) {
		t.Fatal("owned barrier not closed")
	}
}
