//go:build !linux || android

package teechannel

import "context"

// Non-Linux hosts cannot substitute a socket or software TLS transport.
func SuperviseNativeHandoffWorker(_ context.Context, session *ServerSession, _ NativeHandoffScope, _ NativeWorkerLaunch, _ NativeWorkerAuthority) error {
	if session != nil {
		_ = session.Close()
	}
	return ErrDenied
}
