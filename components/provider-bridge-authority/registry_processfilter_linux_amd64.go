//go:build linux && !android && amd64

package bridgeauthority

import (
	"golang.org/x/sys/unix"
)

func processFilterArchitecture() (uint32, []uint32, bool) {
	return unix.AUDIT_ARCH_X86_64, []uint32{unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_FORK, unix.SYS_VFORK, unix.SYS_UNSHARE, unix.SYS_SETNS}, true
}

func executionGoCloneExtraFlags() uint32 { return unix.CLONE_SETTLS }

func executionLegacyMetadataSyscalls() []uint32 {
	return []uint32{unix.SYS_CHMOD, unix.SYS_CHOWN, unix.SYS_LCHOWN, unix.SYS_UTIME, unix.SYS_UTIMES, unix.SYS_FUTIMESAT}
}
