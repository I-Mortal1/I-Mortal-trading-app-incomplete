//go:build !linux || android

package bridgeauthority

import (
	channel "imortal.local/tee-channel"
)

func enforceExecutionRegistryProcessSandbox(*ExecutionRegistryPostExecGuard) (*ExecutionRegistryProcessSandbox, error) {
	return nil, channel.ErrDenied
}
func checkExecutionRegistryProcessSandbox(*ExecutionRegistryProcessSandbox) error {
	return channel.ErrDenied
}
