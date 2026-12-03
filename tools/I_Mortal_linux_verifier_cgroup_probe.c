/* I_Mortal UNSELECTED fixed three-channel public diagnostic launcher. SOURCE ONLY.
 * No compiler/runtime acceptance, app admission, provider or signing authority.
 * Trusted operator factory owns a dedicated root-controlled frozen cgroup and
 * all descriptors. No host-global cgroup/firewall or account changes here.
 * No fork-then-move, numeric-PID signalling, executable or shell fallback.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int I_Mortal_pipe_mode(int fd, int access)
{
    struct stat info;
    int flags;
    if (fd < 3)
        return 0;
    flags = fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & O_ACCMODE) == access &&
           fstat(fd, &info) == 0 && S_ISFIFO(info.st_mode);
}

static int I_Mortal_distinct_pipes(int first, int second)
{
    struct stat a, b;
    return fstat(first, &a) == 0 && fstat(second, &b) == 0 &&
           (a.st_dev != b.st_dev || a.st_ino != b.st_ino);
}

static int I_Mortal_frozen_empty(int cgroup)
{
    char buffer[258], extra = 0;
    int fd = openat(cgroup, "cgroup.events", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    ssize_t length;
    ssize_t tail = -1;
    if (fd < 0)
        return 0;
    length = read(fd, buffer, sizeof(buffer) - 1);
    if (length > 0 && length <= 256)
        tail = read(fd, &extra, 1);
    if (close(fd) != 0 || length != 21 || tail != 0)
        return 0;
    /* Exactly both current kernel fields, in either order, including EOF.
     * Future schema changes require review; no ignored conflicting fields.
     */
    return memcmp(buffer, "populated 0\nfrozen 1\n", 21) == 0 ||
           memcmp(buffer, "frozen 1\npopulated 0\n", 21) == 0;
}

static _Noreturn void I_Mortal_public_child(int out, int machine_status, int err, int barrier, uid_t uid,
                                  gid_t gid, unsigned mode, pid_t parent)
{
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0
    };
    struct __user_cap_data_struct caps[2] = {{0}, {0}};
    struct rlimit zero = {0, 0}, cpu = {1, 1}, memory = {128UL << 20, 128UL << 20};
    int out_copy = -1, status_copy = -1, err_copy = -1, release_copy = -1, status = 111;
    int saved_out = -1, saved_status = -1, saved_err = -1, saved_barrier = -1;
    uid_t real_uid, effective_uid, saved_uid;
    gid_t real_gid, effective_gid, saved_gid;
    char token = 0;
    /* The kernel already placed us into the cgroup and a new network namespace.
     * Only this fixed trusted bootstrap runs after the factory unfreezes it.
     * No file, environment, credential or executable payload is consumed.
     */
    if (setgroups(0, NULL) != 0 || setresgid(gid, gid, gid) != 0 ||
        setresuid(uid, uid, uid) != 0 || syscall(SYS_capset, &header, caps) != 0 ||
        getresuid(&real_uid, &effective_uid, &saved_uid) != 0 ||
        getresgid(&real_gid, &effective_gid, &saved_gid) != 0 ||
        real_uid != uid || effective_uid != uid || saved_uid != uid ||
        real_gid != gid || effective_gid != gid || saved_gid != gid ||
        getgroups(0, NULL) != 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != parent ||
        setrlimit(RLIMIT_CORE, &zero) != 0 || setrlimit(RLIMIT_FSIZE, &zero) != 0 ||
        setrlimit(RLIMIT_CPU, &cpu) != 0 || setrlimit(RLIMIT_AS, &memory) != 0)
        goto finished;
    /* Stage every source above the destination range before remapping. This
     * prevents inputs numbered 3/4 from being overwritten by another channel.
     * No executable consumes any of these descriptors in this fixed probe.
     */
    saved_out = fcntl(out, F_DUPFD_CLOEXEC, 5);
    saved_status = fcntl(machine_status, F_DUPFD_CLOEXEC, 5);
    saved_err = fcntl(err, F_DUPFD_CLOEXEC, 5);
    saved_barrier = fcntl(barrier, F_DUPFD_CLOEXEC, 5);
    if (saved_out < 0 || saved_status < 0 || saved_err < 0 || saved_barrier < 0)
        goto finished;
    out_copy = dup2(saved_out, STDOUT_FILENO);
    err_copy = dup2(saved_err, STDERR_FILENO);
    status_copy = dup3(saved_status, 3, O_CLOEXEC);
    release_copy = dup3(saved_barrier, 4, O_CLOEXEC);
    if (out_copy < 0 || err_copy < 0 || status_copy < 0 || release_copy < 0)
        goto finished;
    /* Close inherited cgroup, pidfd, proxy/network/credential descriptors before
     * reading the public release byte. No fallback if close_range is absent.
     */
    if (syscall(SYS_close_range, 5U, UINT_MAX, 0U) != 0)
        goto finished;
    saved_out = saved_status = saved_err = saved_barrier = -1;
    if (close(STDIN_FILENO) != 0 && errno != EBADF)
        goto finished;
    if (read(release_copy, &token, 1) != 1 || token != 'R')
        goto finished;
    /* Never retry an ambiguous close after possible descriptor reuse. */
    {
        int closed = close(release_copy);
        release_copy = -1;
        if (closed != 0)
            goto finished;
    }
    if (mode == 1) {
        struct timespec delay = {.tv_sec = 1, .tv_nsec = 0};
        if (nanosleep(&delay, NULL) != 0)
            goto finished;
        status = 0;
        goto finished;
    }
    if (mode == 2) {
        status = 7;
        goto finished;
    }
    if (write(out_copy, "Q", 1) != 1 || write(status_copy, "P", 1) != 1 ||
        write(err_copy, "E", 1) != 1)
        goto finished;
    status = 0;
finished:
    /* Close every descriptor acquired in this function, including partially
     * completed duplication paths. Process exit still closes inherited inputs.
     */
    if (release_copy >= 0 && close(release_copy) != 0)
        status = 111;
    if (status_copy >= 0 && close(status_copy) != 0)
        status = 111;
    if (out_copy >= 0 && close(out_copy) != 0)
        status = 111;
    if (err_copy >= 0 && close(err_copy) != 0)
        status = 111;
    if (saved_out >= 0 && close(saved_out) != 0)
        status = 111;
    if (saved_status >= 0 && close(saved_status) != 0)
        status = 111;
    if (saved_err >= 0 && close(saved_err) != 0)
        status = 111;
    if (saved_barrier >= 0 && close(saved_barrier) != 0)
        status = 111;
    _exit(status);
}

int I_Mortal_spawn_frozen_verifier_probe(int cgroup, int out, int machine_status, int err, int barrier,
                                     uid_t uid, gid_t gid, unsigned mode,
                                     int *pidfd_out)
{
    struct stat directory;
    struct statfs filesystem;
    struct clone_args args = {0};
    int pidfd = -1;
    long result;
    pid_t parent;
    /* A fixed diagnostic, not an arbitrary command or user/model interface.
     * Parent must stay outside the child cgroup and own a hard watchdog.
     * This helper does not create/freeze/unfreeze/delegate any cgroup.
     */
    if (pidfd_out != NULL)
        *pidfd_out = -1;
    if (pidfd_out == NULL || cgroup < 3 || mode > 2 || uid == 0 || gid == 0 ||
        uid == (uid_t)-1 || gid == (gid_t)-1 ||
        cgroup == out || cgroup == machine_status || cgroup == err || cgroup == barrier ||
        machine_status == out || machine_status == err || machine_status == barrier ||
        out == err || out == barrier || err == barrier ||
        fstat(cgroup, &directory) != 0 || !S_ISDIR(directory.st_mode) ||
        directory.st_uid != 0 || (directory.st_mode & 0022) != 0 ||
        fstatfs(cgroup, &filesystem) != 0 || filesystem.f_type != CGROUP2_SUPER_MAGIC ||
        !I_Mortal_pipe_mode(out, O_WRONLY) || !I_Mortal_pipe_mode(machine_status, O_WRONLY) ||
        !I_Mortal_pipe_mode(err, O_WRONLY) ||
        !I_Mortal_distinct_pipes(out, machine_status) ||
        !I_Mortal_distinct_pipes(out, err) || !I_Mortal_distinct_pipes(machine_status, err) ||
        !I_Mortal_distinct_pipes(out, barrier) ||
        !I_Mortal_distinct_pipes(machine_status, barrier) || !I_Mortal_distinct_pipes(err, barrier) ||
        !I_Mortal_pipe_mode(barrier, O_RDONLY) || !I_Mortal_frozen_empty(cgroup)) {
        errno = EINVAL;
        return -1;
    }
    /* Factory must verify empty/frozen state and dedicated membership using
     * retained controls, then validate again before releasing the barrier.
     * Successful clone is not a TEE/identity/policy admission receipt.
     */
    parent = getpid();
    args.flags = CLONE_INTO_CGROUP | CLONE_PIDFD | CLONE_NEWNET;
    args.pidfd = (uint64_t)(uintptr_t)&pidfd;
    args.cgroup = (uint64_t)cgroup;
    args.exit_signal = SIGCHLD;
    result = syscall(SYS_clone3, &args, sizeof(args));
    if (result == 0)
        I_Mortal_public_child(out, machine_status, err, barrier, uid, gid, mode, parent);
    if (result < 0)
        return -1; /* ENOSYS/EPERM/etc are denial, never a fallback trigger. */
    *pidfd_out = pidfd;
    return 0; /* Only the retained pidfd is returned, never a signalling PID. */
}
