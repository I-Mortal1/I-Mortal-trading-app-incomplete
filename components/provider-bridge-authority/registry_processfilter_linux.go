//go:build linux && !android

package bridgeauthority

import (
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
	"io"
	"os"
	"strconv"
	"strings"
	"unsafe"
)

const executionGoCloneFlags = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_SYSVSEM | unix.CLONE_THREAD

func executionProcessFilter() ([]unix.SockFilter, error) {
	arch, blocked, ok := processFilterArchitecture()
	if !ok {
		return nil, channel.ErrDenied
	}
	statement := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, K: k, Jt: yes, Jf: no}
	}
	program := []unix.SockFilter{statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, 4), jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, arch, 1, 0), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS), statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, 0)}
	if arch == unix.AUDIT_ARCH_X86_64 {
		program = append(program, jump(unix.BPF_JMP|unix.BPF_JSET|unix.BPF_K, 0x40000000, 0, 1), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS))
	}
	// The registry has no legitimate cross-process memory/debug or kernel-program
	// interface. Deny these even on kernels where capability policy also rejects them.
	blocked = append(blocked, unix.SYS_LISTEN, unix.SYS_ACCEPT, unix.SYS_ACCEPT4, unix.SYS_SOCKETPAIR, unix.SYS_IOCTL, unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV,
		unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD, unix.SYS_KCMP,
		unix.SYS_PERF_EVENT_OPEN, unix.SYS_BPF, unix.SYS_USERFAULTFD,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER)
	// This read-only registry does not create protected records or change metadata.
	blocked = append(blocked, executionLegacyMetadataSyscalls()...)
	blocked = append(blocked, unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2,
		unix.SYS_FCHOWN, unix.SYS_FCHOWNAT, unix.SYS_UTIMENSAT,
		unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR,
		unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR,
		unix.SYS_SETXATTRAT, unix.SYS_REMOVEXATTRAT)
	for _, number := range blocked {
		program = append(program, jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, number, 0, 1), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)))
	}
	// Registry TLS clients need only Internet TCP stream socket creation. Existing
	// inherited Unix credential IPC remains usable; no new Unix peers/pairs open.
	var sockets []unix.SockFilter
	fields := []struct {
		offset uint32
		values []uint32
	}{
		{20, []uint32{0}}, {16, []uint32{unix.AF_INET, unix.AF_INET6}},
		{28, []uint32{0}}, {24, []uint32{unix.SOCK_STREAM, unix.SOCK_STREAM | unix.SOCK_NONBLOCK, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC}},
		{36, []uint32{0}}, {32, []uint32{0, unix.IPPROTO_TCP}},
	}
	for _, field := range fields {
		if len(field.values) == 0 || len(field.values) > 254 {
			return nil, channel.ErrDenied
		}
		sockets = append(sockets, statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, field.offset))
		for i, value := range field.values {
			sockets = append(sockets, jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, value, uint8(len(field.values)-i), 0))
		}
		sockets = append(sockets, statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)))
	}
	sockets = append(sockets, statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW))
	if len(sockets) > 255 {
		return nil, channel.ErrDenied
	}
	program = append(program, jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_SOCKET, 0, uint8(len(sockets))))
	program = append(program, sockets...)
	// Fixed prctl surface. Memory naming is required by the current Go runtime;
	// its sub-operation is constrained. All other setters/options deny.
	zeroWords := func(arguments []uint32) []unix.SockFilter {
		var result []unix.SockFilter
		for _, arg := range arguments {
			for _, offset := range []uint32{16 + arg*8, 20 + arg*8} {
				result = append(result, statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, offset), jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, 0, 1, 0), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)))
			}
		}
		return result
	}
	prctl := []unix.SockFilter{statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, 20), jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, 0, 1, 0), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)), statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, 16)}
	addPrctl := func(option uint32, zeroArguments []uint32) {
		checks := zeroWords(zeroArguments)
		prctl = append(prctl, jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, option, 0, uint8(len(checks)+1)))
		prctl = append(prctl, checks...)
		prctl = append(prctl, statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW))
	}
	for _, option := range []uint32{unix.PR_GET_DUMPABLE, unix.PR_GET_NO_NEW_PRIVS, unix.PR_GET_SECCOMP, unix.PR_SET_DUMPABLE} {
		addPrctl(option, []uint32{1, 2, 3, 4, 5})
	}
	addPrctl(unix.PR_SET_VMA, []uint32{1, 5}) // PR_SET_VMA_ANON_NAME == 0
	prctl = append(prctl, statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)))
	if len(prctl) > 255 {
		return nil, channel.ErrDenied
	}
	program = append(program, jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_PRCTL, 0, uint8(len(prctl))))
	program = append(program, prctl...)
	program = append(program, jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_CLONE3, 0, 1), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS)), jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_CLONE, 0, 7), statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, 20), jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, 0, 1, 0), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)), statement(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, 16), jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, executionGoCloneFlags, 2, 0), jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, executionGoCloneFlags|executionGoCloneExtraFlags(), 1, 0), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM)), statement(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW))
	if len(program) > 4096 {
		return nil, channel.ErrDenied
	}
	return program, nil
}
func processFilterCount() (uint64, error) {
	entries, err := os.ReadDir("/proc/self/task")
	if err != nil || len(entries) < 1 || len(entries) > 256 {
		return 0, channel.ErrDenied
	}
	minimum := ^uint64(0)
	for _, entry := range entries {
		id, err := strconv.ParseInt(entry.Name(), 10, 32)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != entry.Name() {
			return 0, channel.ErrDenied
		}
		file, err := os.Open("/proc/self/task/" + entry.Name() + "/status")
		if err != nil {
			return 0, channel.ErrDenied
		}
		raw, readError := io.ReadAll(io.LimitReader(file, 65537))
		file.Close()
		if readError != nil || len(raw) > 65536 {
			return 0, channel.ErrDenied
		}
		mode, count, modeSeen, countSeen := uint64(0), uint64(0), false, false
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 1 {
				continue
			}
			if fields[0] == "Seccomp:" {
				if len(fields) != 2 || modeSeen {
					return 0, channel.ErrDenied
				}
				mode, err = strconv.ParseUint(fields[1], 10, 64)
				if err != nil {
					return 0, channel.ErrDenied
				}
				modeSeen = true
			}
			if fields[0] == "Seccomp_filters:" {
				if len(fields) != 2 || countSeen {
					return 0, channel.ErrDenied
				}
				count, err = strconv.ParseUint(fields[1], 10, 64)
				if err != nil {
					return 0, channel.ErrDenied
				}
				countSeen = true
			}
		}
		if !modeSeen || !countSeen || mode > 2 || mode == 1 || mode == 0 && count != 0 || mode == 2 && count == 0 {
			return 0, channel.ErrDenied
		}
		if count < minimum {
			minimum = count
		}
	}
	return minimum, nil
}
func enforceExecutionRegistryProcessSandbox(g *ExecutionRegistryPostExecGuard) (*ExecutionRegistryProcessSandbox, error) {
	if g == nil || g.Check() != nil {
		return nil, channel.ErrDenied
	}
	before, err := processFilterCount()
	if err != nil {
		return nil, channel.ErrDenied
	}
	filter, err := executionProcessFilter()
	if err != nil {
		return nil, channel.ErrDenied
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	result, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	if errno != 0 || result != 0 {
		return nil, channel.ErrDenied
	}
	// TSYNC is mandatory and atomic; never fall back to a per-thread installation.
	sandbox := &ExecutionRegistryProcessSandbox{guard: g, pid: os.Getpid(), minimumFilters: before + 1}
	if sandbox.Check() != nil {
		return nil, channel.ErrDenied
	}
	return sandbox, nil
}
func checkExecutionRegistryProcessSandbox(s *ExecutionRegistryProcessSandbox) error {
	if s.pid != os.Getpid() || s.guard == nil || s.minimumFilters == 0 || s.guard.Check() != nil {
		return channel.ErrDenied
	}
	count, err := processFilterCount()
	if err != nil || count < s.minimumFilters {
		return channel.ErrDenied
	}
	return nil
}
