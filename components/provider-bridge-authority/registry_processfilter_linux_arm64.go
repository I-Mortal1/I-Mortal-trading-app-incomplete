//go:build linux && !android && arm64

package bridgeauthority

import (
	"golang.org/x/sys/unix"
)

func processFilterArchitecture() (uint32, []uint32, bool) {
	return unix.AUDIT_ARCH_AARCH64, []uint32{unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_UNSHARE, unix.SYS_SETNS}, true
}

func executionGoCloneExtraFlags() uint32 { return 0 }

func executionLegacyMetadataSyscalls() []uint32 { return nil }
