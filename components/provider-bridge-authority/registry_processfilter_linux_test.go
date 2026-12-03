//go:build linux && !android && (amd64 || arm64)

package bridgeauthority

import (
	"golang.org/x/sys/unix"
	"testing"
)

// Interpret only the deliberately small cBPF instruction set emitted by this policy.
func filterDecision(t *testing.T, arch, number uint32, flags uint64) uint32 {
	t.Helper()
	return filterDecisionArgs(t, arch, number, [6]uint64{flags})
}
func filterDecisionArgs(t *testing.T, arch, number uint32, args [6]uint64) uint32 {
	t.Helper()
	program, err := executionProcessFilter()
	if err != nil {
		t.Fatal(err)
	}
	var accumulator uint32
	for pc, steps := 0, 0; pc < len(program) && steps < 256; pc, steps = pc+1, steps+1 {
		i := program[pc]
		switch i.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			switch i.K {
			case 0:
				accumulator = number
			case 4:
				accumulator = arch
			default:
				if i.K < 16 || i.K >= 64 || i.K%4 != 0 {
					t.Fatal("unexpected offset")
				}
				arg := (i.K - 16) / 8
				accumulator = uint32(args[arg])
				if (i.K-16)%8 == 4 {
					accumulator = uint32(args[arg] >> 32)
				}
			}
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if accumulator == i.K {
				pc += int(i.Jt)
			} else {
				pc += int(i.Jf)
			}
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			if accumulator&i.K != 0 {
				pc += int(i.Jt)
			} else {
				pc += int(i.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return i.K
		default:
			t.Fatal("unexpected instruction")
		}
	}
	t.Fatal("no terminal decision")
	return 0
}
func TestRegistryProcessFilter(t *testing.T) {
	arch, blocked, _ := processFilterArchitecture()
	deny := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	cases := []struct {
		name         string
		arch, number uint32
		flags        uint64
		want         uint32
	}{
		{"wrong-architecture", 0, unix.SYS_READ, 0, unix.SECCOMP_RET_KILL_PROCESS},
		{"clone3-fallback", arch, unix.SYS_CLONE3, 0, unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{"runtime-thread", arch, unix.SYS_CLONE, executionGoCloneFlags, unix.SECCOMP_RET_ALLOW},
		{"runtime-thread-tls", arch, unix.SYS_CLONE, uint64(executionGoCloneFlags | executionGoCloneExtraFlags()), unix.SECCOMP_RET_ALLOW},
		{"process-clone", arch, unix.SYS_CLONE, 0, deny},
		{"thread-with-signal", arch, unix.SYS_CLONE, executionGoCloneFlags | 17, deny},
		{"high-flags", arch, unix.SYS_CLONE, uint64(executionGoCloneFlags) | (uint64(1) << 32), deny},
	}
	for _, n := range blocked {
		cases = append(cases, struct {
			name         string
			arch, number uint32
			flags        uint64
			want         uint32
		}{"blocked", arch, n, 0, deny})
	}
	for _, n := range []uint32{unix.SYS_READ, unix.SYS_WRITE, unix.SYS_FUTEX, unix.SYS_CLOCK_GETTIME} {
		cases = append(cases, struct {
			name         string
			arch, number uint32
			flags        uint64
			want         uint32
		}{"allowed-nonprocess", arch, n, 0, unix.SECCOMP_RET_ALLOW})
	}
	if arch == unix.AUDIT_ARCH_X86_64 {
		cases = append(cases, struct {
			name         string
			arch, number uint32
			flags        uint64
			want         uint32
		}{"x32", arch, 0x40000000, 0, unix.SECCOMP_RET_KILL_PROCESS})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := filterDecision(t, c.arch, c.number, c.flags); got != c.want {
				t.Fatalf("decision %x want %x", got, c.want)
			}
		})
	}
}
func TestRegistryProcessSandboxInvalidToken(t *testing.T) {
	if (*ExecutionRegistryProcessSandbox)(nil).Check() == nil || (&ExecutionRegistryProcessSandbox{}).Check() == nil {
		t.Fatal("invalid token accepted")
	}
	if _, err := EnforceExecutionRegistryProcessSandbox(nil); err == nil {
		t.Fatal("missing process guard accepted")
	}
}

// This expectation is independent of the architecture's process-launch list.
func TestRegistryProcessFilterSensitiveInterfaces(t *testing.T) {
	arch, _, _ := processFilterArchitecture()
	cases := []struct {
		name   string
		number uint32
	}{
		{"ptrace", unix.SYS_PTRACE}, {"process-memory-read", unix.SYS_PROCESS_VM_READV},
		{"process-memory-write", unix.SYS_PROCESS_VM_WRITEV}, {"foreign-descriptor", unix.SYS_PIDFD_GETFD},
		{"kernel-object-comparison", unix.SYS_KCMP}, {"performance-events", unix.SYS_PERF_EVENT_OPEN},
		{"bpf", unix.SYS_BPF}, {"userfaultfd", unix.SYS_USERFAULTFD},
		{"uring-setup", unix.SYS_IO_URING_SETUP}, {"uring-enter", unix.SYS_IO_URING_ENTER},
		{"uring-register", unix.SYS_IO_URING_REGISTER},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := filterDecision(t, arch, c.number, 0); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
				t.Fatalf("sensitive interface decision %x", got)
			}
		})
	}
}

func TestRegistryProcessFilterMetadata(t *testing.T) {
	arch, _, _ := processFilterArchitecture()
	cases := []uint32{unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2, unix.SYS_FCHOWN, unix.SYS_FCHOWNAT, unix.SYS_UTIMENSAT, unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR, unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR, unix.SYS_SETXATTRAT, unix.SYS_REMOVEXATTRAT}
	// Legacy syscall numbers from the amd64 ABI; absent from the arm64 ABI.
	if arch == unix.AUDIT_ARCH_X86_64 {
		cases = append(cases, 90, 92, 94, 132, 235, 261)
	}
	for _, number := range cases {
		if got := filterDecision(t, arch, number, 0); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
			t.Fatalf("metadata syscall %d accepted: %x", number, got)
		}
	}
	// Metadata inspection remains available for runtime checks.
	for _, number := range []uint32{unix.SYS_FSTAT, unix.SYS_STATFS, unix.SYS_GETXATTR, unix.SYS_LISTXATTR} {
		if got := filterDecision(t, arch, number, 0); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("inspection syscall %d denied", number)
		}
	}
}

func TestRegistryProcessFilterIoctl(t *testing.T) {
	arch, _, _ := processFilterArchitecture()
	if got := filterDecision(t, arch, unix.SYS_IOCTL, 0); got != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
		t.Fatalf("ioctl accepted: %x", got)
	}
	for _, number := range []uint32{unix.SYS_FCNTL, unix.SYS_GETSOCKOPT, unix.SYS_SETSOCKOPT} {
		if got := filterDecision(t, arch, number, 0); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("socket operation denied: %d", number)
		}
	}
}

func TestRegistryProcessFilterPrctl(t *testing.T) {
	arch, _, _ := processFilterArchitecture()
	deny := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	cases := []struct {
		name string
		args [6]uint64
		want uint32
	}{
		{"get-dumpable", [6]uint64{unix.PR_GET_DUMPABLE}, unix.SECCOMP_RET_ALLOW},
		{"get-nnp", [6]uint64{unix.PR_GET_NO_NEW_PRIVS}, unix.SECCOMP_RET_ALLOW},
		{"get-seccomp", [6]uint64{unix.PR_GET_SECCOMP}, unix.SECCOMP_RET_ALLOW},
		{"set-dumpable-zero", [6]uint64{unix.PR_SET_DUMPABLE}, unix.SECCOMP_RET_ALLOW},
		{"set-dumpable-one", [6]uint64{unix.PR_SET_DUMPABLE, 1}, deny},
		{"set-dumpable-two", [6]uint64{unix.PR_SET_DUMPABLE, 2}, deny},
		{"set-dumpable-high", [6]uint64{unix.PR_SET_DUMPABLE, 1 << 32}, deny},
		{"option-high", [6]uint64{uint64(unix.PR_GET_DUMPABLE) | (1 << 32)}, deny},
		{"query-unused", [6]uint64{unix.PR_GET_DUMPABLE, 0, 0, 0, 0, 1}, deny},
		{"setter-unused", [6]uint64{unix.PR_SET_DUMPABLE, 0, 1}, deny},
		{"vma-name", [6]uint64{unix.PR_SET_VMA, 0, 4096, 4096, 8192}, unix.SECCOMP_RET_ALLOW},
		{"vma-subop", [6]uint64{unix.PR_SET_VMA, 1}, deny},
		{"vma-subop-high", [6]uint64{unix.PR_SET_VMA, 1 << 32}, deny},
		{"vma-unused", [6]uint64{unix.PR_SET_VMA, 0, 0, 0, 0, 1}, deny},
		{"set-ptracer", [6]uint64{unix.PR_SET_PTRACER}, deny},
		{"set-keepcaps", [6]uint64{unix.PR_SET_KEEPCAPS}, deny},
		{"set-name", [6]uint64{unix.PR_SET_NAME}, deny},
		{"unknown", [6]uint64{0xffffffff}, deny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := filterDecisionArgs(t, arch, unix.SYS_PRCTL, c.args); got != c.want {
				t.Fatalf("decision %x want %x", got, c.want)
			}
		})
	}
}

func TestRegistryProcessFilterSockets(t *testing.T) {
	arch, _, _ := processFilterArchitecture()
	deny := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	for _, family := range []uint64{unix.AF_INET, unix.AF_INET6} {
		for _, kind := range []uint64{unix.SOCK_STREAM, unix.SOCK_STREAM | unix.SOCK_NONBLOCK, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC} {
			for _, protocol := range []uint64{0, unix.IPPROTO_TCP} {
				if got := filterDecisionArgs(t, arch, unix.SYS_SOCKET, [6]uint64{family, kind, protocol}); got != unix.SECCOMP_RET_ALLOW {
					t.Fatalf("TCP socket denied: %x", got)
				}
			}
		}
	}
	cases := []struct {
		name string
		args [6]uint64
	}{
		{"unix", [6]uint64{unix.AF_UNIX, unix.SOCK_STREAM, 0}},
		{"udp", [6]uint64{unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDP}},
		{"raw", [6]uint64{unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP}},
		{"netlink", [6]uint64{unix.AF_NETLINK, unix.SOCK_RAW, 0}},
		{"packet", [6]uint64{unix.AF_PACKET, unix.SOCK_RAW, 0}},
		{"seqpacket", [6]uint64{unix.AF_INET, unix.SOCK_SEQPACKET, 0}},
		{"family-high", [6]uint64{unix.AF_INET | (1 << 32), unix.SOCK_STREAM, 0}},
		{"type-high", [6]uint64{unix.AF_INET, unix.SOCK_STREAM | (1 << 32), 0}},
		{"protocol-high", [6]uint64{unix.AF_INET, unix.SOCK_STREAM, 1 << 32}},
		{"wrong-protocol", [6]uint64{unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_UDP}},
		{"unknown-flags", [6]uint64{unix.AF_INET, unix.SOCK_STREAM | 0x40000000, 0}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := filterDecisionArgs(t, arch, unix.SYS_SOCKET, c.args); got != deny {
				t.Fatalf("socket accepted: %x", got)
			}
		})
	}
	if got := filterDecisionArgs(t, arch, unix.SYS_SOCKETPAIR, [6]uint64{unix.AF_UNIX, unix.SOCK_SEQPACKET, 0}); got != deny {
		t.Fatal("socketpair accepted")
	}
}

func TestRegistryProcessFilterServerCalls(t *testing.T) {
	arch, _, _ := processFilterArchitecture()
	deny := uint32(unix.SECCOMP_RET_ERRNO) | uint32(unix.EPERM)
	for _, number := range []uint32{unix.SYS_LISTEN, unix.SYS_ACCEPT, unix.SYS_ACCEPT4} {
		if got := filterDecisionArgs(t, arch, number, [6]uint64{}); got != deny {
			t.Fatalf("server syscall %d accepted", number)
		}
	}
	for _, number := range []uint32{unix.SYS_CONNECT, unix.SYS_SENDMSG, unix.SYS_RECVMSG} {
		if got := filterDecisionArgs(t, arch, number, [6]uint64{}); got != unix.SECCOMP_RET_ALLOW {
			t.Fatalf("client/inherited IPC syscall %d denied", number)
		}
	}
}
