// TEST ONLY executable, no authority, credentials, TPM or provider key handling.
package main

import (
	"golang.org/x/sys/unix"
	bridge "imortal.local/provider-bridge-authority"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"time"
	"unsafe"
)

func main() {
	guard, err := bridge.EnforceExecutionRegistryPostExec()
	if err != nil {
		os.Exit(81)
	}
	// This same legitimate socket ioctl must work before installation.
	var available int32 = -1
	_, _, errno := unix.RawSyscall(unix.SYS_IOCTL, 3, unix.TIOCINQ, uintptr(unsafe.Pointer(&available)))
	if errno != 0 || available != 0 {
		os.Exit(97)
	}
	// These ordinary unprivileged creations must work before filtering.
	for _, spec := range [][3]int{{unix.AF_UNIX, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, 0}, {unix.AF_INET, unix.SOCK_DGRAM | unix.SOCK_CLOEXEC, unix.IPPROTO_UDP}} {
		fd, e := unix.Socket(spec[0], spec[1], spec[2])
		if e != nil {
			os.Exit(106)
		}
		unix.Close(fd)
	}
	pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		os.Exit(107)
	}
	unix.Close(pair[0])
	unix.Close(pair[1])
	// An unprivileged listener works before installation; accept errors are EBADF.
	server, e := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if e != nil || unix.Bind(server, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}) != nil || unix.Listen(server, 1) != nil {
		os.Exit(110)
	}
	unix.Close(server)
	for _, number := range []uintptr{unix.SYS_ACCEPT, unix.SYS_ACCEPT4} {
		_, _, err := unix.RawSyscall6(number, ^uintptr(0), 0, 0, 0, 0, 0)
		if err != unix.EBADF {
			os.Exit(111)
		}
	}
	sandbox, err := bridge.EnforceExecutionRegistryProcessSandbox(guard)
	if err != nil {
		os.Exit(85)
	}

	for _, spec := range [][3]int{{unix.AF_UNIX, unix.SOCK_STREAM | unix.SOCK_CLOEXEC, 0}, {unix.AF_INET, unix.SOCK_DGRAM | unix.SOCK_CLOEXEC, unix.IPPROTO_UDP}} {
		fd, e := unix.Socket(spec[0], spec[1], spec[2])
		if e != unix.EPERM {
			if fd >= 0 {
				unix.Close(fd)
			}
			os.Exit(108)
		}
	}
	if pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0); e != unix.EPERM {
		if e == nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
		}
		os.Exit(109)
	}
	available = 0x12345678
	_, _, errno = unix.RawSyscall(unix.SYS_IOCTL, 3, unix.TIOCINQ, uintptr(unsafe.Pointer(&available)))
	if errno != unix.EPERM || available != 0x12345678 {
		os.Exit(98)
	}
	// Hold more OS threads than existed before this test, forcing thread creation
	// through the installed filter rather than just rescheduling existing threads.
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil || len(tasks) > 64 {
		os.Exit(88)
	}
	// Public synthetic fixture is parent-created in a disposable working directory.
	data, err := os.ReadFile("write-sentinel")
	if err != nil || string(data) != "SAFE!" {
		os.Exit(90)
	}
	for _, path := range []string{"write-sentinel", "new-file", "/dev/null"} {
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0600)
		if err != unix.EACCES {
			if fd >= 0 {
				unix.Close(fd)
			}
			os.Exit(91)
		}
	}
	if unix.Truncate("write-sentinel", 0) != unix.EACCES || unix.Unlink("write-sentinel") != unix.EACCES || unix.Mkdir("new-directory", 0700) != unix.EACCES {
		os.Exit(92)
	}
	fd, err := unix.Open("write-sentinel", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		os.Exit(94)
	}
	if unix.Chmod("write-sentinel", 0600) != unix.EPERM || unix.Fchmod(fd, 0600) != unix.EPERM || unix.Fchown(fd, -1, -1) != unix.EPERM {
		os.Exit(95)
	}
	unix.Close(fd)
	metadata := []uintptr{unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2, unix.SYS_FCHOWN, unix.SYS_FCHOWNAT, unix.SYS_UTIMENSAT, unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR, unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR, unix.SYS_SETXATTRAT, unix.SYS_REMOVEXATTRAT}
	if runtime.GOARCH == "amd64" {
		metadata = append(metadata, 90, 92, 94, 132, 235, 261)
	}
	for _, number := range metadata {
		bad := ^uintptr(0)
		_, _, errno := unix.RawSyscall6(number, bad, bad, bad, bad, bad, bad)
		if errno != unix.EPERM {
			os.Exit(96)
		}
	}
	workers := len(tasks) + 2
	runtime.GOMAXPROCS(2)
	ready, release, done := make(chan struct{}, workers), make(chan struct{}), make(chan struct{}, workers)
	for i := 0; i < workers; i++ {
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			fd, err := unix.Open("/dev/null", unix.O_WRONLY|unix.O_CLOEXEC, 0)
			if err != unix.EACCES {
				if fd >= 0 {
					unix.Close(fd)
				}
				os.Exit(93)
			}
			ready <- struct{}{}
			<-release
			done <- struct{}{}
		}()
	}
	for i := 0; i < workers; i++ {
		<-ready
	}
	if guard.Check() != nil || sandbox.Check() != nil {
		os.Exit(82)
	}
	close(release)
	for i := 0; i < workers; i++ {
		<-done
	}
	// Every argument is deliberately invalid: an unfiltered regression cannot
	// trace a process, read memory, duplicate a descriptor or create kernel objects.
	for _, number := range []uintptr{unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV,
		unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_GETFD, unix.SYS_KCMP,
		unix.SYS_PERF_EVENT_OPEN, unix.SYS_BPF, unix.SYS_USERFAULTFD,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER} {
		bad := ^uintptr(0)
		_, _, errno := unix.RawSyscall6(number, bad, bad, bad, bad, bad, bad)
		if errno != unix.EPERM {
			os.Exit(89)
		}
	}
	// Invalid pointers are safe even if filtering regresses; no executable or child is created.
	for _, number := range []uintptr{unix.SYS_EXECVE, unix.SYS_EXECVEAT} {
		_, _, errno := unix.RawSyscall6(number, 0, 0, 0, 0, 0, 0)
		if errno != unix.EPERM {
			os.Exit(86)
		}
	}
	_, _, errno = unix.RawSyscall6(unix.SYS_CLONE3, 0, 0, 0, 0, 0, 0)
	if errno != unix.ENOSYS {
		os.Exit(87)
	}
	// A valid bound socket cannot become a listener after installation.
	server, e = unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if e != nil || unix.Bind(server, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}) != nil || unix.Listen(server, 1) != unix.EPERM {
		os.Exit(112)
	}
	unix.Close(server)
	for _, number := range []uintptr{unix.SYS_ACCEPT, unix.SYS_ACCEPT4} {
		_, _, err := unix.RawSyscall6(number, ^uintptr(0), 0, 0, 0, 0, 0)
		if err != unix.EPERM {
			os.Exit(113)
		}
	}
	// Only the unconfined parent hosts the public echo server.
	address, err := os.ReadFile("tcp-fixture-address")
	if err != nil {
		os.Exit(99)
	}
	host, port, err := net.SplitHostPort(string(address))
	n, portErr := strconv.Atoi(port)
	if err != nil || host != "127.0.0.1" || portErr != nil || n < 1 || n > 65535 {
		os.Exit(114)
	}
	connection, err := net.DialTimeout("tcp4", string(address), 2*time.Second)
	if err != nil {
		os.Exit(100)
	}
	connection.SetDeadline(time.Now().Add(2 * time.Second))
	var message [2]byte
	_, err = io.ReadFull(connection, message[:])
	connection.Close()
	if err != nil || string(message[:]) != "OK" {
		os.Exit(101)
	}
	// Unsafe process-protection changes must now be prevented by the kernel.
	if unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) != unix.EPERM {
		os.Exit(83)
	}
	if unix.Prctl(unix.PR_SET_KEEPCAPS, 0, 0, 0, 0) != unix.EPERM {
		os.Exit(102)
	}
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		os.Exit(103)
	}
	if guard.Check() != nil || sandbox.Check() != nil {
		os.Exit(104)
	}
	// A different deliberately corrupted invariant must still invalidate tokens.
	public, err := unix.Open("write-sentinel", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil || unix.Dup2(public, 1) != nil {
		os.Exit(105)
	}
	unix.Close(public)
	if guard.Check() == nil || sandbox.Check() == nil {
		os.Exit(84)
	}
	os.Exit(0)
}
