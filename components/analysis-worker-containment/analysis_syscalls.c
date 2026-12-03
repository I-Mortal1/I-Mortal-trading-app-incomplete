/* I_Mortal staged x86-64 analysis filter, not an approved production launcher.
 * Trusted constructor only; no callable model API. Requires read-only image,
 * namespace isolation and resource limits separately. This is not a complete
 * syscall allowlist or a replacement for native admission/independent review.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#if !defined(__x86_64__) || defined(__ILP32__)
#error I_Mortal requires separately reviewed architecture policy
#endif
#define DENY(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)
#define THREAD_FLAGS (CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID)

__attribute__((constructor)) static void contain(void) {
    struct sock_filter rules[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        /* Do not admit the x32 syscall ABI through an x86-64 number policy. */
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,0x40000000U,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        /* I_Mortal: startup set dumpable=0 before installing this filter.
         * Do not let later native code reopen dumps or opt into external tracing.
         * Read-only prctl status checks continue to the existing syscall policy. */
        /* I_Mortal debug policy block BEGIN */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_prctl,0,6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_SET_DUMPABLE,2,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_SET_PTRACER,1,0),
        /* Native supervisor establishes this before guard loading. Untrusted
         * code must not disable or substitute parent-death retirement later. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_SET_PDEATHSIG,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        /* I_Mortal debug policy block END */
        /* clone3 arguments are pointer-backed and cannot be inspected safely
         * by classic BPF. ENOSYS permits libc's tightly filtered clone fallback. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,0,6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,THREAD_FLAGS,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        DENY(SYS_fork), DENY(SYS_vfork), DENY(SYS_execve), DENY(SYS_execveat),
        DENY(SYS_ptrace), DENY(SYS_process_vm_readv), DENY(SYS_process_vm_writev),
        DENY(SYS_pidfd_getfd), DENY(SYS_socket), DENY(SYS_socketpair),
        /* I_Mortal socket-operation block BEGIN */
        /* Independent defense against accidental socket inheritance. Generic
         * read/write can still operate on sockets: exact descriptor admission
         * remains mandatory. Future typed broker IPC must use admitted pipes,
         * never SCM_RIGHTS/socket channels or a model-created listener. */
        DENY(SYS_connect), DENY(SYS_bind), DENY(SYS_listen),
        DENY(SYS_accept), DENY(SYS_accept4), DENY(SYS_shutdown),
        DENY(SYS_sendto), DENY(SYS_sendmsg), DENY(SYS_sendmmsg),
        DENY(SYS_recvfrom), DENY(SYS_recvmsg), DENY(SYS_recvmmsg),
        DENY(SYS_getsockname), DENY(SYS_getpeername),
        DENY(SYS_getsockopt), DENY(SYS_setsockopt),
        /* I_Mortal socket-operation block END */
        DENY(SYS_unshare), DENY(SYS_setns), DENY(SYS_mount), DENY(SYS_umount2),
        DENY(SYS_pivot_root), DENY(SYS_chroot), DENY(SYS_bpf),
        DENY(SYS_perf_event_open), DENY(SYS_userfaultfd),
        DENY(SYS_io_uring_setup), DENY(SYS_io_uring_enter), DENY(SYS_io_uring_register),
        DENY(SYS_keyctl), DENY(SYS_add_key), DENY(SYS_request_key),
        /* Keep the admitted local identity fixed. UID-scoped metadata drops
         * must not be bypassed by a later identity transition. Admission still
         * independently requires zero capabilities and reviewed credentials. */
        DENY(SYS_setuid), DENY(SYS_setgid),
        DENY(SYS_setreuid), DENY(SYS_setregid),
        DENY(SYS_setresuid), DENY(SYS_setresgid),
        DENY(SYS_setfsuid), DENY(SYS_setfsgid),
        DENY(SYS_setgroups), DENY(SYS_capset),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={.len=sizeof(rules)/sizeof(rules[0]),.filter=rules};
    /* No secrets in the preload reference; remove this bootstrap-only variable
     * before app code runs. Fail closed if any setup operation is unavailable. */
    if (getuid()==0 || geteuid()==0 || unsetenv("LD_PRELOAD")!=0
        || prctl(PR_SET_DUMPABLE,0,0,0,0)!=0
        || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0
        || syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_TSYNC,&program)!=0)
        _exit(126);
}
