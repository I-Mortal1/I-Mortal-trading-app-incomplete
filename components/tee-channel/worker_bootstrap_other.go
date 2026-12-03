//go:build !linux || android

package teechannel

// No fallback process-identity provider on unsupported server platforms.
func ValidateNativeWorkerBootstrap([]byte, int, NativeHandoffScope) (NativeWorkerBootstrap, error) {
	return NativeWorkerBootstrap{}, ErrDenied
}
