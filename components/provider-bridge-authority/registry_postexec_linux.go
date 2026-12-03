//go:build linux && !android

package bridgeauthority

import (
	"bytes"
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
	"io"
	"os"
	"strconv"
	"strings"
)

func inheritedThreadProtection() error {
	var fs unix.Statfs_t
	if unix.Statfs("/proc/self/task", &fs) != nil || uint64(fs.Type) != uint64(unix.PROC_SUPER_MAGIC) {
		return channel.ErrDenied
	}
	entries, err := os.ReadDir("/proc/self/task")
	if err != nil || len(entries) < 1 || len(entries) > 256 {
		return channel.ErrDenied
	}
	for _, entry := range entries {
		id, err := strconv.ParseInt(entry.Name(), 10, 32)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != entry.Name() {
			return channel.ErrDenied
		}
		file, err := os.Open("/proc/self/task/" + entry.Name() + "/status")
		if err != nil {
			return channel.ErrDenied
		}
		data, readError := io.ReadAll(io.LimitReader(file, 65537))
		file.Close()
		if readError != nil || len(data) == 0 || len(data) > 65536 {
			return channel.ErrDenied
		}
		found := map[string]bool{}
		for _, line := range bytes.Split(data, []byte{'\n'}) {
			fields := strings.Fields(string(line))
			if len(fields) == 0 {
				continue
			}
			name := fields[0]
			switch name {
			case "NoNewPrivs:":
				if len(fields) != 2 || fields[1] != "1" || found[name] {
					return channel.ErrDenied
				}
				found[name] = true
			case "CapInh:", "CapPrm:", "CapEff:", "CapAmb:":
				if len(fields) != 2 || len(fields[1]) != 16 || found[name] {
					return channel.ErrDenied
				}
				value, err := strconv.ParseUint(fields[1], 16, 64)
				if err != nil || value != 0 {
					return channel.ErrDenied
				}
				found[name] = true
			case "Tgid:":
				if len(fields) != 2 || fields[1] != strconv.Itoa(os.Getpid()) {
					return channel.ErrDenied
				}
				found[name] = true
			case "Pid:":
				if len(fields) != 2 || fields[1] != entry.Name() {
					return channel.ErrDenied
				}
				found[name] = true
			}
		}
		if len(found) != 7 {
			return channel.ErrDenied
		}
	}
	return nil
}
func postExecStreams() error {
	for fd := 0; fd < 3; fd++ {
		var st unix.Stat_t
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil || unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != unix.Mkdev(1, 3) {
			return channel.ErrDenied
		}
		mode := flags & unix.O_ACCMODE
		if fd == 0 && mode != unix.O_RDONLY && mode != unix.O_RDWR || fd != 0 && mode != unix.O_WRONLY && mode != unix.O_RDWR {
			return channel.ErrDenied
		}
	}
	return nil
}
func enforceExecutionRegistryPostExec() (*ExecutionRegistryPostExecGuard, error) {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() || len(os.Environ()) != 0 || len(os.Args) != 1 || os.Args[0] != "imortal-execution-registry" || postExecStreams() != nil || inheritedThreadProtection() != nil {
		return nil, channel.ErrDenied
	}
	// NNP is per thread: REQUIRE it inherited on every task, rather than setting
	// just one Go runtime thread. Dumpability and core limits are process-wide.
	if unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}) != nil || unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		return nil, channel.ErrDenied
	}
	guard := &ExecutionRegistryPostExecGuard{pid: os.Getpid(), uid: os.Geteuid(), gid: os.Getegid()}
	if guard.Check() != nil {
		return nil, channel.ErrDenied
	}
	return guard, nil
}
func checkExecutionRegistryPostExec(g *ExecutionRegistryPostExecGuard) error {
	if g.pid != os.Getpid() || g.uid != os.Geteuid() || g.gid != os.Getegid() || g.uid == 0 || os.Getuid() != g.uid || os.Getgid() != g.gid || len(os.Environ()) != 0 || len(os.Args) != 1 || os.Args[0] != "imortal-execution-registry" || postExecStreams() != nil {
		return channel.ErrDenied
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	var core unix.Rlimit
	if err != nil || dumpable != 0 || unix.Getrlimit(unix.RLIMIT_CORE, &core) != nil || core.Cur != 0 || core.Max != 0 || inheritedThreadProtection() != nil {
		return channel.ErrDenied
	}
	return nil
}
