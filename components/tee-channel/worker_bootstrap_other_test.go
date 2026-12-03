//go:build !linux || android

package teechannel

import "testing"

func TestNativeWorkerBootstrapUnavailable(t *testing.T) {
	for _, wire := range [][]byte{nil, []byte(`{"protocol":"imortal-native-worker-bootstrap-v1"}`)} {
		body, err := ValidateNativeWorkerBootstrap(wire, -1, NativeHandoffScope{Grant: [32]byte{1}, InfoDigest: [32]byte{2}})
		if err != ErrDenied || body != (NativeWorkerBootstrap{}) {
			t.Fatal("unsupported platform must deny without a bootstrap identity")
		}
	}
}
