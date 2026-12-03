//go:build !linux || android

package teechannel

import "context"

// Unsupported platforms retire the owned typed session, but do not reinterpret
// a raw Unix descriptor as a platform handle or admit a native transport.
func ServeNativeHandoff(_ context.Context, _ int, _ NativeHandoffPeer, _ NativeHandoffScope, session *ServerSession, _ NativeHandoffAuthority) error {
	retireNativeHandoffSession(session)
	return ErrDenied
}
