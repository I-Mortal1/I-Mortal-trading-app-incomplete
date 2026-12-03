#ifndef IMORTAL_TEST_MLOCK_DENIAL_H
#define IMORTAL_TEST_MLOCK_DENIAL_H
/* Fault injection only. Not packaged in production archives. Existing locked
 * pages stay locked; force the next guard reassertion to fail in the kernel. */
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/mman.h>
static void inject_mlock_denial(void){
    struct sock_filter filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mlockall,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={4,filter};
    assert(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program,0,0)==0);
    errno=0;assert(mlockall(MCL_CURRENT|MCL_FUTURE)==-1 && errno==EPERM);
}
#endif
