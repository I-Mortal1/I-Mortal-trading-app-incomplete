package bridgeauthority

import (
	channel "imortal.local/tee-channel"
)

// Process-creation filter only; not filesystem/network/memory isolation or admission.
type ExecutionRegistryProcessSandbox struct {
	guard          *ExecutionRegistryPostExecGuard
	pid            int
	minimumFilters uint64
}

func EnforceExecutionRegistryProcessSandbox(g *ExecutionRegistryPostExecGuard) (*ExecutionRegistryProcessSandbox, error) {
	return enforceExecutionRegistryProcessSandbox(g)
}
func (s *ExecutionRegistryProcessSandbox) Check() error {
	if s == nil {
		return channel.ErrDenied
	}
	return checkExecutionRegistryProcessSandbox(s)
}
