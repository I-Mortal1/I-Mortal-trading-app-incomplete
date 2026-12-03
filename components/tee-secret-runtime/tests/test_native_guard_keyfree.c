/* I_Mortal local guard acceptance probe; public memory/metadata only.
 * This is not a worker, signer, provider, key fixture or production enrollment. */
#define _GNU_SOURCE
#include "../runtime_guard.h"
#include "../filesystem_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned checks;
static int require(int good, unsigned code) {
    if (!good) {
        printf("{\"title\":\"I_Mortal key-free native guard\",\"passed\":false,\"failure_code\":%u,\"production_ready\":false}\n",code);
        return -1;
    }
    ++checks;
    return 0;
}
#define CHECK(test, code) do { if (require((test),(code))) return 1; } while (0)
static int denied(long number) {
    errno=0;
    return syscall(number,-1L,0L,0L,0L,0L,0L)==-1 && errno==EPERM;
}
static int public_baselines(void) {
    const int families[]={AF_INET,AF_INET6,AF_UNIX};
    for (size_t i=0;i<sizeof(families)/sizeof(families[0]);++i) {
        int fd=socket(families[i],SOCK_STREAM|SOCK_CLOEXEC,0);
        if (fd<0 || close(fd)) return -1; /* No bind/connect/send. */
    }
    const char *paths[]={"/proc/self/status","/dev/null"};
    for (size_t i=0;i<sizeof(paths)/sizeof(paths[0]);++i) {
        int fd=open(paths[i],O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        if (fd<0 || close(fd)) return -1; /* Never read contents. */
    }
    int fd=open("/dev/null",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    return fd>=0 && close(fd)==0 ? 0 : -1; /* Never write. */
}
int main(void) {
#if !defined(__linux__) || !defined(__x86_64__)
    return 1;
#else
    if (setvbuf(stdout,NULL,_IONBF,0) || setvbuf(stderr,NULL,_IONBF,0)) return 1;
    if (public_baselines()!=0) { (void)require(0,100); return 1; }
    CHECK(geteuid()!=0,1);
    CHECK(imortal_runtime_guard_check()==-1,2);
    CHECK(imortal_runtime_guard_inherited_descriptors(NULL,0)==0,3);
    /* This diagnostic intentionally uses output pipes. It must NOT qualify the
     * null-standard-stream contract required for a production worker. */
    CHECK(imortal_runtime_guard_null_standard_streams()==-1,4);
    CHECK(imortal_runtime_guard_init()==0,5);
    CHECK(imortal_runtime_guard_check()==0,6);
    CHECK(imortal_runtime_guard_init()==-1,7);
    void *region=imortal_guarded_alloc(4096);
    CHECK(region!=NULL,8);
    memset(region,0x41,4096); /* Explicit public test bytes, never private material. */
    CHECK(imortal_guarded_free(region,4096)==0,9);
    CHECK(imortal_filesystem_guard(-1)==0,10);
    CHECK(imortal_runtime_guard_check()==0,11);
    CHECK(imortal_filesystem_guard(-1)==-1,12);
    const int families[]={AF_INET,AF_INET6,AF_UNIX};
    for (size_t i=0;i<sizeof(families)/sizeof(families[0]);++i) {
        errno=0;
        int fd=socket(families[i],SOCK_STREAM|SOCK_CLOEXEC,0);
        int good=fd==-1 && errno==EPERM;
        if (fd>=0) close(fd); /* No bind/connect/send even if a filter is broken. */
        CHECK(good,20+(unsigned)i);
    }
    CHECK(denied(SYS_connect),30);
    CHECK(denied(SYS_bind),31);
    CHECK(denied(SYS_listen),32);
    const char *paths[]={"/proc/self/status","/dev/null"};
    for (size_t i=0;i<sizeof(paths)/sizeof(paths[0]);++i) {
        errno=0;
        int fd=open(paths[i],O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        int good=fd==-1 && (errno==EPERM || errno==EACCES);
        if (fd>=0) close(fd); /* No contents are ever read. */
        CHECK(good,40+(unsigned)i);
    }
    errno=0;
    int fd=open("/dev/null",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    int good=fd==-1 && (errno==EPERM || errno==EACCES);
    if (fd>=0) close(fd); /* No writes are performed. */
    CHECK(good,42);
    char *arguments[]={"I_Mortal-no-executable",NULL};
    errno=0;
    CHECK(syscall(SYS_execve,"",arguments,NULL)==-1 && errno==EPERM,50);
    CHECK(denied(SYS_ptrace),51);
    CHECK(denied(SYS_io_uring_setup),52);
    CHECK(denied(SYS_bpf),53);
    CHECK(denied(SYS_unshare),54);
    CHECK(denied(SYS_setns),55);
    /* Never invoke fork/clone to test denial: a broken filter could create a
     * process. No credential path, real endpoint, namespace or PID is supplied. */
    CHECK(imortal_runtime_guard_check()==0,60);
    printf("{\"title\":\"I_Mortal key-free native guard\",\"passed\":true,\"checks\":%u,\"production_ready\":false,\"live_signing_enabled\":false}\n",checks);
    return 0;
#endif
}
