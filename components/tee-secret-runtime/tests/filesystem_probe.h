#ifndef IMORTAL_TEST_FILESYSTEM_PROBE_H
#define IMORTAL_TEST_FILESYSTEM_PROBE_H
/* Synthetic fixture assertions only, never linked into the worker archive. */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
static void prepare_filesystem_probe(void){
    int fd=open("/proc/self/status",O_RDONLY|O_CLOEXEC);assert(fd>=3);assert(close(fd)==0);
#ifdef IMORTAL_BLOCK_LANDLOCK
    struct sock_filter filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_landlock_create_ruleset,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={4,filter};
    assert(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0);
    assert(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)==0);
#endif
}
static void assert_filesystem_confined(void){
    errno=0;assert(open("/proc/self/status",O_RDONLY|O_CLOEXEC)==-1 && errno==EACCES);
    errno=0;assert(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC)==-1 && errno==EACCES);
}
#endif
