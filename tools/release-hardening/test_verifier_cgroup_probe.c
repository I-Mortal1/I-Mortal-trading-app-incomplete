/* I_Mortal public syscall-double harness. No real child/kernel-control calls. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

struct public_fd { int live, access, inode; mode_t mode; };
static struct public_fd handles[128];
static jmp_buf escaped;
static int exit_status, clone_calls, writes, duplicate_closes;
static int duplicate_calls, remap_calls, fail_duplicate, fail_remap, fail_write;
static int bad_uid, bad_gid, extra_groups, fail_range, bad_release;
static int events_read;
static uid_t chosen_uid;
static gid_t chosen_gid;

static void reset(void)
{
    memset(handles, 0, sizeof(handles));
    exit_status = clone_calls = writes = duplicate_closes = 0;
    duplicate_calls = remap_calls = fail_duplicate = fail_remap = fail_write = 0;
    bad_uid = bad_gid = extra_groups = fail_range = bad_release = events_read = 0;
    for (int fd = 0; fd <= 6; ++fd)
        handles[fd] = (struct public_fd){1, fd == 6 ? O_RDONLY : O_WRONLY, 100 + fd, S_IFIFO};
    handles[10] = (struct public_fd){1, O_RDONLY, 110, S_IFDIR | 0700};
}

static int public_fstat(int fd, struct stat *out)
{
    if (fd < 0 || fd >= 128 || !handles[fd].live) { errno = EBADF; return -1; }
    memset(out, 0, sizeof(*out));
    out->st_dev = 1; out->st_ino = (ino_t)handles[fd].inode;
    out->st_mode = handles[fd].mode; out->st_uid = 0;
    return 0;
}
static int public_fstatfs(int fd, struct statfs *out)
{ assert(fd == 10); memset(out, 0, sizeof(*out)); out->f_type = CGROUP2_SUPER_MAGIC; return 0; }
static int public_fcntl(int fd, int command, ...)
{
    assert(fd >= 0 && fd < 128 && handles[fd].live);
    if (command == F_GETFL) return handles[fd].access;
    assert(command == F_DUPFD_CLOEXEC);
    ++duplicate_calls;
    if (duplicate_calls == fail_duplicate) { errno = EMFILE; return -1; }
    va_list args; va_start(args, command); int minimum = va_arg(args, int); va_end(args);
    for (int target = minimum; target < 128; ++target)
        if (!handles[target].live) { handles[target] = handles[fd]; return target; }
    assert(0); return -1;
}
static int public_remap(int fd, int target)
{
    assert(fd >= 5 && fd < 128 && handles[fd].live && target >= 1 && target <= 4);
    ++remap_calls;
    if (remap_calls == fail_remap) { errno = EMFILE; return -1; }
    handles[target] = handles[fd]; return target;
}
static int public_dup2(int fd, int target) { return public_remap(fd, target); }
static int public_dup3(int fd, int target, int flags)
{ assert(flags == O_CLOEXEC); return public_remap(fd, target); }
static int public_close(int fd)
{
    assert(fd >= 0 && fd < 128);
    if (!handles[fd].live) { ++duplicate_closes; errno = EBADF; return -1; }
    handles[fd].live = 0; return 0;
}
static int public_openat(int directory, const char *name, int flags, ...)
{
    assert(directory == 10 && strcmp(name, "cgroup.events") == 0);
    assert(flags == (O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    handles[20] = (struct public_fd){1, O_RDONLY, 120, S_IFREG}; return 20;
}
static ssize_t public_read(int fd, void *out, size_t size)
{
    assert(handles[fd].live);
    if (fd == 20) {
        if (events_read++) return 0;
        assert(size >= 21); memcpy(out, "populated 0\nfrozen 1\n", 21); return 21;
    }
    assert(fd == 4 && size == 1 && handles[fd].inode == 106);
    *(char *)out = bad_release ? 'X' : 'R'; return 1;
}
static ssize_t public_write(int fd, const void *data, size_t size)
{
    ++writes;
    if (writes == fail_write) { errno = EIO; return -1; }
    assert(size == 1 && handles[fd].live);
    assert((fd == 1 && handles[fd].inode == 103 && *(const char *)data == 'Q') ||
           (fd == 3 && handles[fd].inode == 104 && *(const char *)data == 'P') ||
           (fd == 2 && handles[fd].inode == 105 && *(const char *)data == 'E'));
    return 1;
}
static int public_setgroups(size_t count, const gid_t *groups) { assert(count == 0 && groups == NULL); return 0; }
static int public_setresuid(uid_t a, uid_t b, uid_t c) { assert(a == b && b == c); chosen_uid = a; return 0; }
static int public_setresgid(gid_t a, gid_t b, gid_t c) { assert(a == b && b == c); chosen_gid = a; return 0; }
static int public_getresuid(uid_t *a, uid_t *b, uid_t *c)
{ *a = *b = *c = chosen_uid; if (bad_uid) *c = 0; return 0; }
static int public_getresgid(gid_t *a, gid_t *b, gid_t *c)
{ *a = *b = *c = chosen_gid; if (bad_gid) *c = 0; return 0; }
static int public_getgroups(int size, gid_t *groups) { assert(size == 0 && groups == NULL); return extra_groups; }
static int public_prctl(int command, ...) { (void)command; return 0; }
static int public_setrlimit(__rlimit_resource_t resource, const struct rlimit *limit)
{ (void)resource; assert(limit != NULL); return 0; }
static pid_t public_getpid(void) { return 42; }
static pid_t public_getppid(void) { return 42; }
static int public_nanosleep(const struct timespec *request, struct timespec *remaining)
{ assert(request->tv_sec == 1 && remaining == NULL); return 0; }
static long public_syscall(long number, ...)
{
    if (number == SYS_capset) return 0;
    if (number == SYS_close_range) {
        if (fail_range) { errno = ENOSYS; return -1; }
        for (int fd = 5; fd < 128; ++fd) handles[fd].live = 0;
        return 0;
    }
    assert(number == SYS_clone3); ++clone_calls;
    va_list list; va_start(list, number); struct clone_args *args = va_arg(list, struct clone_args *); va_end(list);
    assert(args->flags == (CLONE_INTO_CGROUP | CLONE_PIDFD | CLONE_NEWNET));
    assert(args->cgroup == 10 && args->exit_signal == SIGCHLD);
    *(int *)(uintptr_t)args->pidfd = 77; return 123;
}
static _Noreturn void public_exit(int status)
{
    exit_status = status;
    /* Model kernel descriptor teardown, without performing a process exit. */
    for (int fd = 0; fd < 128; ++fd) handles[fd].live = 0;
    longjmp(escaped, 1);
}

#define fstat public_fstat
#define fstatfs public_fstatfs
#define fcntl public_fcntl
#define dup2 public_dup2
#define dup3 public_dup3
#define close public_close
#define openat public_openat
#define read public_read
#define write public_write
#define setgroups public_setgroups
#define setresuid public_setresuid
#define setresgid public_setresgid
#define getresuid public_getresuid
#define getresgid public_getresgid
#define getgroups public_getgroups
#define prctl public_prctl
#define setrlimit public_setrlimit
#define getpid public_getpid
#define getppid public_getppid
#define nanosleep public_nanosleep
#define syscall public_syscall
#define _exit public_exit
#include "probe.c"

static void child_case(int expected, int expected_writes)
{
    if (setjmp(escaped) == 0) I_Mortal_public_child(3, 4, 5, 6, 1000, 1000, 0, 42);
    assert(exit_status == expected && writes == expected_writes && duplicate_closes == 0);
    for (int fd = 0; fd < 128; ++fd) assert(!handles[fd].live);
}

int main(void)
{
    int count = 0, pidfd;
    reset(); assert(I_Mortal_spawn_frozen_verifier_probe(10, 3, 4, 5, 6, 1000, 1000, 0, &pidfd) == 0);
    assert(pidfd == 77 && clone_calls == 1); ++count;
    reset(); assert(I_Mortal_spawn_frozen_verifier_probe(10, 3, 4, 5, 6, (uid_t)-1, 1000, 0, &pidfd) == -1);
    assert(pidfd == -1 && clone_calls == 0); ++count;
    reset(); assert(I_Mortal_spawn_frozen_verifier_probe(10, 3, 4, 5, 6, 1000, (gid_t)-1, 0, &pidfd) == -1);
    assert(pidfd == -1 && clone_calls == 0); ++count;
    for (int first = 3; first < 6; ++first) for (int second = first + 1; second <= 6; ++second) {
        reset(); handles[second].inode = handles[first].inode;
        assert(I_Mortal_spawn_frozen_verifier_probe(10, 3, 4, 5, 6, 1000, 1000, 0, &pidfd) == -1);
        assert(pidfd == -1 && clone_calls == 0); ++count;
    }
    reset(); child_case(0, 3); ++count;
    for (int failure = 1; failure <= 4; ++failure) { reset(); fail_duplicate = failure; child_case(111, 0); ++count; }
    for (int failure = 1; failure <= 4; ++failure) { reset(); fail_remap = failure; child_case(111, 0); ++count; }
    reset(); bad_uid = 1; child_case(111, 0); ++count;
    reset(); bad_gid = 1; child_case(111, 0); ++count;
    reset(); extra_groups = 1; child_case(111, 0); ++count;
    reset(); fail_range = 1; child_case(111, 0); ++count;
    reset(); bad_release = 1; child_case(111, 0); ++count;
    for (int failure = 1; failure <= 3; ++failure) { reset(); fail_write = failure; child_case(111, failure); ++count; }
    assert(count == 26);
    puts("I_MORTAL_DIAGNOSTIC_VERIFIER_NATIVE_DOUBLE_CASES=26;PASS");
    return 0;
}
