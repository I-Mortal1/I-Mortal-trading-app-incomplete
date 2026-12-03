package bridgeauthority

import (
	channel "imortal.local/tee-channel"
)

// Local process protection only, not attestation, admission or a complete sandbox.
// The dedicated host must call Enforce before acquiring sensitive capabilities,
// and Check at sensitive boundaries. No flag is treated as signing authority.
type ExecutionRegistryPostExecGuard struct{ pid, uid, gid int }

func EnforceExecutionRegistryPostExec() (*ExecutionRegistryPostExecGuard, error) {
	return enforceExecutionRegistryPostExec()
}
func (g *ExecutionRegistryPostExecGuard) Check() error {
	if g == nil {
		return channel.ErrDenied
	}
	return checkExecutionRegistryPostExec(g)
}
