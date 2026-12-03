//go:build !linux || android

package bridgeauthority

import (
	channel "imortal.local/tee-channel"
)

// VM-backend-only primitive. No client OS is accepted by this denial stub.
func enforceExecutionRegistryPostExec() (*ExecutionRegistryPostExecGuard, error) {
	return nil, channel.ErrDenied
}
func checkExecutionRegistryPostExec(*ExecutionRegistryPostExecGuard) error { return channel.ErrDenied }
