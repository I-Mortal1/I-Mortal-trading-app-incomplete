#define _GNU_SOURCE
#include "runtime_guard.h"
#include "descriptor_decimal.h"
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/personality.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>

/* One worker thread owns all operations; no shared-library/Python interface.
 * Maximum 16 bounded regions. Metadata never contains private material. */
struct region { void *base; void *data; size_t length; size_t mapped; };
static struct region regions[16];
static pid_t owner_pid, owner_tid;
static int ready;
static int single_thread(void);

int imortal_runtime_guard_null_standard_streams(void) {
    if(single_thread()!=0)return -1;
    for(int fd=0;fd<3;++fd){
        struct stat metadata;
        int flags=fcntl(fd,F_GETFL);
        if(flags<0 || fstat(fd,&metadata) || !S_ISCHR(metadata.st_mode) ||
           metadata.st_rdev!=makedev(1,3))return -1;
        int mode=flags&O_ACCMODE;
        if((fd==0 && mode!=O_RDONLY && mode!=O_RDWR) ||
           (fd!=0 && mode!=O_WRONLY && mode!=O_RDWR))return -1;
    }
    return 0;
}

int imortal_runtime_guard_inherited_descriptors(const int *allowed,size_t count) {
    if(count>16 || (count&&!allowed) || single_thread()!=0)return -1;
    for(int fd=0;fd<3;++fd)if(fcntl(fd,F_GETFD)<0)return -1;
    for(size_t i=0;i<count;++i){
        if(allowed[i]<3 || fcntl(allowed[i],F_GETFD)<0)return -1;
        for(size_t j=0;j<i;++j)if(allowed[j]==allowed[i])return -1;
    }
    DIR *directory=opendir("/proc/self/fd");if(!directory)return -1;
    int audit=dirfd(directory),result=0;unsigned entries=0;struct statfs filesystem;
    if(audit<0 || fstatfs(audit,&filesystem) || filesystem.f_type!=PROC_SUPER_MAGIC)result=-1;
    struct dirent *entry;
    while(result==0){
        errno=0;entry=readdir(directory);
        if(!entry){if(errno)result=-1;break;}
        if(++entries>64){result=-1;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        int fd;
        if(imortal_parse_descriptor_decimal(entry->d_name,&fd)!=0){result=-1;break;}
        if(fd<3 || fd==audit)continue;
        int declared=0;
        for(size_t i=0;i<count;++i)if(allowed[i]==fd)declared=1;
        if(!declared)result=-1;
    }
    if(closedir(directory))result=-1;
    for(size_t i=0;i<count;++i)if(fcntl(allowed[i],F_GETFD)<0)result=-1;
    return result;
}

int imortal_runtime_guard_owner(void) {
    return ready && getpid() == owner_pid && syscall(SYS_gettid) == owner_tid ? 0 : -1;
}

static int single_thread(void) {
    DIR *directory = opendir("/proc/self/task");
    if (!directory) return -1;
    struct statfs filesystem;int descriptor=dirfd(directory);
    int valid=descriptor>=0 && fstatfs(descriptor,&filesystem)==0 && filesystem.f_type==PROC_SUPER_MAGIC;
    unsigned count=0,entries=0;
    while(valid){
        errno=0;struct dirent *entry=readdir(directory);
        if(!entry){if(errno)valid=0;break;}
        if(++entries>64){valid=0;break;}
        if(entry->d_name[0]>='0' && entry->d_name[0]<='9' && ++count>1){valid=0;break;}
    }
    if(closedir(directory)!=0)valid=0;
    return valid && count==1 ? 0 : -1;
}

static int no_fork_or_exec(void) {
    const uint32_t self_pid=(uint32_t)getpid(),self_tid=(uint32_t)syscall(SYS_gettid);
#if defined(__x86_64__)
    const unsigned architecture = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const unsigned architecture = AUDIT_ARCH_AARCH64;
#else
    return -1;
#endif
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, architecture, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
#define DENY_SYSCALL(n) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (n), 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
        /* Closed prctl modes: guard queries, irreversible no-new-privileges,
         * and additive seccomp filtering. Never expose names, ptracer exceptions
         * or parent-death changes as post-admission control channels. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_prctl,0,18),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,14),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_GET_DUMPABLE,13,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_GET_NO_NEW_PRIVS,12,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_GET_SECCOMP,11,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_SET_NO_NEW_PRIVS,1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,PR_SET_SECCOMP,4,8),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,1,5,4),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,2),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SECCOMP_MODE_FILTER,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
#ifdef SYS_fork
        DENY_SYSCALL(SYS_fork),
#endif
#ifdef SYS_vfork
        DENY_SYSCALL(SYS_vfork),
#endif
        DENY_SYSCALL(SYS_clone),
#ifdef SYS_clone3
        DENY_SYSCALL(SYS_clone3),
#endif
        DENY_SYSCALL(SYS_execve),
#ifdef SYS_execveat
        DENY_SYSCALL(SYS_execveat),
#endif
        DENY_SYSCALL(SYS_ptrace),
        /* Preserve self-directed failure handling; reject process groups,
         * foreign tasks and alternate queued/pidfd signal entry points. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_kill,0,7),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,self_pid,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_tkill,0,7),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,self_tid,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_tgkill,0,13),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,self_pid,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,self_tid,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
#ifdef SYS_rt_sigqueueinfo
        DENY_SYSCALL(SYS_rt_sigqueueinfo),
#endif
#ifdef SYS_rt_tgsigqueueinfo
        DENY_SYSCALL(SYS_rt_tgsigqueueinfo),
#endif
#ifdef SYS_pidfd_send_signal
        DENY_SYSCALL(SYS_pidfd_send_signal),
#endif
#ifdef SYS_process_madvise
        DENY_SYSCALL(SYS_process_madvise),
#endif
#ifdef SYS_process_mrelease
        DENY_SYSCALL(SYS_process_mrelease),
#endif

        /* No device-control interface is required by this dedicated worker.
         * This also blocks regular-file/socket ioctl paths outside Landlock's
         * device-only mediation. Hardware providers need separate admission. */
        DENY_SYSCALL(SYS_ioctl),
        /* No new executable/shared/file-backed mappings or reversible dump/fork
         * advice. Loader dependencies must already be admitted before this guard. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mmap,0,10),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,~(PROT_READ|PROT_WRITE),4,0),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[3])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,2),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[3])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MAP_PRIVATE|MAP_ANONYMOUS,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_mprotect,0,7),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,~(PROT_READ|PROT_WRITE),1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_madvise,0,9),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,5),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MADV_DONTDUMP,4,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MADV_DONTFORK,3,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MADV_DONTNEED,2,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),

        /* No ambient kernel IPC/keyring or memory-file provider is admitted.
         * Private anonymous guarded memory and the inherited channel remain
         * the supported process-local storage and communication mechanisms. */
#ifdef SYS_memfd_create
        DENY_SYSCALL(SYS_memfd_create),
#endif
#ifdef SYS_memfd_secret
        DENY_SYSCALL(SYS_memfd_secret),
#endif
#ifdef SYS_shmget
        DENY_SYSCALL(SYS_shmget),
#endif
#ifdef SYS_shmat
        DENY_SYSCALL(SYS_shmat),
#endif
#ifdef SYS_shmdt
        DENY_SYSCALL(SYS_shmdt),
#endif
#ifdef SYS_shmctl
        DENY_SYSCALL(SYS_shmctl),
#endif
#ifdef SYS_msgget
        DENY_SYSCALL(SYS_msgget),
#endif
#ifdef SYS_msgsnd
        DENY_SYSCALL(SYS_msgsnd),
#endif
#ifdef SYS_msgrcv
        DENY_SYSCALL(SYS_msgrcv),
#endif
#ifdef SYS_msgctl
        DENY_SYSCALL(SYS_msgctl),
#endif
#ifdef SYS_semget
        DENY_SYSCALL(SYS_semget),
#endif
#ifdef SYS_semop
        DENY_SYSCALL(SYS_semop),
#endif
#ifdef SYS_semtimedop
        DENY_SYSCALL(SYS_semtimedop),
#endif
#ifdef SYS_semctl
        DENY_SYSCALL(SYS_semctl),
#endif
#ifdef SYS_mq_open
        DENY_SYSCALL(SYS_mq_open),
#endif
#ifdef SYS_mq_unlink
        DENY_SYSCALL(SYS_mq_unlink),
#endif
#ifdef SYS_mq_timedsend
        DENY_SYSCALL(SYS_mq_timedsend),
#endif
#ifdef SYS_mq_timedreceive
        DENY_SYSCALL(SYS_mq_timedreceive),
#endif
#ifdef SYS_mq_notify
        DENY_SYSCALL(SYS_mq_notify),
#endif
#ifdef SYS_mq_getsetattr
        DENY_SYSCALL(SYS_mq_getsetattr),
#endif
#ifdef SYS_add_key
        DENY_SYSCALL(SYS_add_key),
#endif
#ifdef SYS_request_key
        DENY_SYSCALL(SYS_request_key),
#endif
#ifdef SYS_keyctl
        DENY_SYSCALL(SYS_keyctl),
#endif

        /* Descriptor controls are a closed set: read flags, or only strengthen
         * close-on-exec. Block async signal ownership, leases, status changes,
         * duplication through fcntl and unknown/future commands. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fcntl,0,15),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,F_GETFD,9,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,F_GETFL,8,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,F_SETFD,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,FD_CLOEXEC,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        /* Landlock does not mediate all metadata operations. Only exact private
         * record permissions are needed: fchmod(fd,0600). Check both words;
         * supported audit architectures are little-endian x86_64/aarch64. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_fchmod,0,6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[1])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0600,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
#ifdef SYS_chmod
        DENY_SYSCALL(SYS_chmod),
#endif
#ifdef SYS_fchmodat
        DENY_SYSCALL(SYS_fchmodat),
#endif
#ifdef SYS_fchmodat2
        DENY_SYSCALL(SYS_fchmodat2),
#endif
#ifdef SYS_chown
        DENY_SYSCALL(SYS_chown),
#endif
#ifdef SYS_lchown
        DENY_SYSCALL(SYS_lchown),
#endif
#ifdef SYS_fchown
        DENY_SYSCALL(SYS_fchown),
#endif
#ifdef SYS_fchownat
        DENY_SYSCALL(SYS_fchownat),
#endif
#ifdef SYS_utime
        DENY_SYSCALL(SYS_utime),
#endif
#ifdef SYS_utimes
        DENY_SYSCALL(SYS_utimes),
#endif
#ifdef SYS_futimesat
        DENY_SYSCALL(SYS_futimesat),
#endif
#ifdef SYS_utimensat
        DENY_SYSCALL(SYS_utimensat),
#endif
#ifdef SYS_setxattr
        DENY_SYSCALL(SYS_setxattr),
#endif
#ifdef SYS_lsetxattr
        DENY_SYSCALL(SYS_lsetxattr),
#endif
#ifdef SYS_fsetxattr
        DENY_SYSCALL(SYS_fsetxattr),
#endif
#ifdef SYS_removexattr
        DENY_SYSCALL(SYS_removexattr),
#endif
#ifdef SYS_lremovexattr
        DENY_SYSCALL(SYS_lremovexattr),
#endif
#ifdef SYS_fremovexattr
        DENY_SYSCALL(SYS_fremovexattr),
#endif
#ifdef SYS_setxattrat
        DENY_SYSCALL(SYS_setxattrat),
#endif
#ifdef SYS_removexattrat
        DENY_SYSCALL(SYS_removexattrat),
#endif

        /* The dedicated worker exchanges bytes only over its pre-admitted
         * private channel. New sockets/connections are never a provider path.
         * Preserve send/recv for that channel; this is not filesystem isolation. */
        DENY_SYSCALL(SYS_socket),
        DENY_SYSCALL(SYS_socketpair),
        DENY_SYSCALL(SYS_connect),
        DENY_SYSCALL(SYS_bind),
        DENY_SYSCALL(SYS_listen),
        DENY_SYSCALL(SYS_accept),
        DENY_SYSCALL(SYS_accept4),
        /* Process/descriptor access and namespace bypasses are unnecessary in
         * this single-threaded worker. This remains a restriction layer, not
         * a complete filesystem/network sandbox or hardware authorization. */
#ifdef SYS_process_vm_readv
        DENY_SYSCALL(SYS_process_vm_readv),
#endif
#ifdef SYS_process_vm_writev
        DENY_SYSCALL(SYS_process_vm_writev),
#endif
#ifdef SYS_pidfd_getfd
        DENY_SYSCALL(SYS_pidfd_getfd),
#endif
#ifdef SYS_kcmp
        DENY_SYSCALL(SYS_kcmp),
#endif
#ifdef SYS_bpf
        DENY_SYSCALL(SYS_bpf),
#endif
#ifdef SYS_perf_event_open
        DENY_SYSCALL(SYS_perf_event_open),
#endif
#ifdef SYS_userfaultfd
        DENY_SYSCALL(SYS_userfaultfd),
#endif
#ifdef SYS_io_uring_setup
        DENY_SYSCALL(SYS_io_uring_setup),
#endif
#ifdef SYS_io_uring_enter
        DENY_SYSCALL(SYS_io_uring_enter),
#endif
#ifdef SYS_io_uring_register
        DENY_SYSCALL(SYS_io_uring_register),
#endif
#ifdef SYS_unshare
        DENY_SYSCALL(SYS_unshare),
#endif
#ifdef SYS_setns
        DENY_SYSCALL(SYS_setns),
#endif
#ifdef SYS_mount
        DENY_SYSCALL(SYS_mount),
#endif
#ifdef SYS_umount2
        DENY_SYSCALL(SYS_umount2),
#endif
#ifdef SYS_pivot_root
        DENY_SYSCALL(SYS_pivot_root),
#endif
#ifdef SYS_chroot
        DENY_SYSCALL(SYS_chroot),
#endif
#ifdef SYS_open_by_handle_at
        DENY_SYSCALL(SYS_open_by_handle_at),
#endif
#ifdef SYS_name_to_handle_at
        DENY_SYSCALL(SYS_name_to_handle_at),
#endif
        DENY_SYSCALL(SYS_munlockall),
        DENY_SYSCALL(SYS_munlock),
        /* Resource limits are immutable after admission: self queries only. */
#ifdef SYS_prlimit64
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_prlimit64,0,11),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,7),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,self_pid,0,4),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,0,2),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
#endif
        /* Closed syscall set, layered with the argument restrictions above and
         * mandatory worker filesystem/descriptor admission. No unknown fallback. */
#define ALLOW_SYSCALL(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
#ifdef SYS_read
        ALLOW_SYSCALL(SYS_read),
#endif
#ifdef SYS_write
        ALLOW_SYSCALL(SYS_write),
#endif
#ifdef SYS_readv
        ALLOW_SYSCALL(SYS_readv),
#endif
#ifdef SYS_writev
        ALLOW_SYSCALL(SYS_writev),
#endif
#ifdef SYS_pread64
        ALLOW_SYSCALL(SYS_pread64),
#endif
#ifdef SYS_close
        ALLOW_SYSCALL(SYS_close),
#endif
#ifdef SYS_lseek
        ALLOW_SYSCALL(SYS_lseek),
#endif
#ifdef SYS_openat
        ALLOW_SYSCALL(SYS_openat),
#endif
#ifdef SYS_fstat
        ALLOW_SYSCALL(SYS_fstat),
#endif
#ifdef SYS_newfstatat
        ALLOW_SYSCALL(SYS_newfstatat),
#endif
#ifdef SYS_statx
        ALLOW_SYSCALL(SYS_statx),
#endif
#ifdef SYS_fstatfs
        ALLOW_SYSCALL(SYS_fstatfs),
#endif
#ifdef SYS_getdents64
        ALLOW_SYSCALL(SYS_getdents64),
#endif
#ifdef SYS_fsync
        ALLOW_SYSCALL(SYS_fsync),
#endif
#ifdef SYS_fdatasync
        ALLOW_SYSCALL(SYS_fdatasync),
#endif
#ifdef SYS_linkat
        ALLOW_SYSCALL(SYS_linkat),
#endif
#ifdef SYS_unlinkat
        ALLOW_SYSCALL(SYS_unlinkat),
#endif
#ifdef SYS_unlink
        ALLOW_SYSCALL(SYS_unlink),
#endif
#ifdef SYS_mkdir
        ALLOW_SYSCALL(SYS_mkdir),
#endif
#ifdef SYS_rmdir
        ALLOW_SYSCALL(SYS_rmdir),
#endif
#ifdef SYS_fchmod
        ALLOW_SYSCALL(SYS_fchmod),
#endif
#ifdef SYS_munmap
        ALLOW_SYSCALL(SYS_munmap),
#endif
#ifdef SYS_brk
        ALLOW_SYSCALL(SYS_brk),
#endif
#ifdef SYS_mlock
        ALLOW_SYSCALL(SYS_mlock),
#endif
#ifdef SYS_mlock2
        ALLOW_SYSCALL(SYS_mlock2),
#endif
#ifdef SYS_mlockall
        ALLOW_SYSCALL(SYS_mlockall),
#endif
#ifdef SYS_futex
        ALLOW_SYSCALL(SYS_futex),
#endif
#ifdef SYS_getrandom
        ALLOW_SYSCALL(SYS_getrandom),
#endif
#ifdef SYS_getpid
        ALLOW_SYSCALL(SYS_getpid),
#endif
#ifdef SYS_getppid
        ALLOW_SYSCALL(SYS_getppid),
#endif
#ifdef SYS_gettid
        ALLOW_SYSCALL(SYS_gettid),
#endif
#ifdef SYS_getuid
        ALLOW_SYSCALL(SYS_getuid),
#endif
#ifdef SYS_geteuid
        ALLOW_SYSCALL(SYS_geteuid),
#endif
#ifdef SYS_getgid
        ALLOW_SYSCALL(SYS_getgid),
#endif
#ifdef SYS_getegid
        ALLOW_SYSCALL(SYS_getegid),
#endif
#ifdef SYS_capget
        ALLOW_SYSCALL(SYS_capget),
#endif
#ifdef SYS_getrlimit
        ALLOW_SYSCALL(SYS_getrlimit),
#endif
#ifdef SYS_rt_sigaction
        ALLOW_SYSCALL(SYS_rt_sigaction),
#endif
#ifdef SYS_rt_sigprocmask
        ALLOW_SYSCALL(SYS_rt_sigprocmask),
#endif
#ifdef SYS_rt_sigreturn
        ALLOW_SYSCALL(SYS_rt_sigreturn),
#endif
#ifdef SYS_sigaltstack
        ALLOW_SYSCALL(SYS_sigaltstack),
#endif
#ifdef SYS_clock_gettime
        ALLOW_SYSCALL(SYS_clock_gettime),
#endif
#ifdef SYS_gettimeofday
        ALLOW_SYSCALL(SYS_gettimeofday),
#endif
#ifdef SYS_time
        ALLOW_SYSCALL(SYS_time),
#endif
#ifdef SYS_nanosleep
        ALLOW_SYSCALL(SYS_nanosleep),
#endif
#ifdef SYS_clock_nanosleep
        ALLOW_SYSCALL(SYS_clock_nanosleep),
#endif
#ifdef SYS_restart_syscall
        ALLOW_SYSCALL(SYS_restart_syscall),
#endif
#ifdef SYS_getsockname
        ALLOW_SYSCALL(SYS_getsockname),
#endif
#ifdef SYS_getsockopt
        ALLOW_SYSCALL(SYS_getsockopt),
#endif
#ifdef SYS_setsockopt
        ALLOW_SYSCALL(SYS_setsockopt),
#endif
#ifdef SYS_sendto
        ALLOW_SYSCALL(SYS_sendto),
#endif
#ifdef SYS_recvfrom
        ALLOW_SYSCALL(SYS_recvfrom),
#endif
#ifdef SYS_sendmsg
        ALLOW_SYSCALL(SYS_sendmsg),
#endif
#ifdef SYS_recvmsg
        ALLOW_SYSCALL(SYS_recvmsg),
#endif
#ifdef SYS_shutdown
        ALLOW_SYSCALL(SYS_shutdown),
#endif
#ifdef SYS_exit
        ALLOW_SYSCALL(SYS_exit),
#endif
#ifdef SYS_exit_group
        ALLOW_SYSCALL(SYS_exit_group),
#endif
#ifdef SYS_landlock_create_ruleset
        ALLOW_SYSCALL(SYS_landlock_create_ruleset),
#endif
#ifdef SYS_landlock_add_rule
        ALLOW_SYSCALL(SYS_landlock_add_rule),
#endif
#ifdef SYS_landlock_restrict_self
        ALLOW_SYSCALL(SYS_landlock_restrict_self),
#endif
#undef ALLOW_SYSCALL
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
#undef DENY_SYSCALL
    };
    struct sock_fprog program = {(unsigned short)(sizeof(filter) / sizeof(filter[0])), filter};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0);
}

static int least_privilege(void) {
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2] = {{0}};
    if (geteuid() == 0 || syscall(SYS_capget, &header, caps) != 0) return -1;
    for (size_t i = 0; i < 2; ++i)
        if (caps[i].effective || caps[i].permitted || caps[i].inheritable) return -1;
    return 0;
}

int imortal_runtime_guard_check(void) {
    struct rlimit core;
    if (!ready || getpid() != owner_pid || syscall(SYS_gettid) != owner_tid ||
        least_privilege() != 0 || single_thread() != 0 || getrlimit(RLIMIT_CORE, &core) != 0 ||
        core.rlim_cur != 0 || core.rlim_max != 0 ||
        prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
        prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != SECCOMP_MODE_FILTER) return -1;
    /* Reassert locking on every guarded operation; no late unlocked fallback. */
    if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) return -1;
    return 0;
}

int imortal_runtime_guard_init(void) {
    struct rlimit core = {0, 0};
    if (ready) return -1;
    int initial_personality=personality(0xffffffffUL);
    if(initial_personality<0 || (initial_personality&READ_IMPLIES_EXEC))return -1;
    if (least_privilege() != 0 || single_thread() != 0 || setrlimit(RLIMIT_CORE, &core) != 0 ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        mlockall(MCL_CURRENT | MCL_FUTURE) != 0 || no_fork_or_exec() != 0) return -1;
    owner_pid = getpid(); owner_tid = (pid_t)syscall(SYS_gettid); ready = 1;
    if (imortal_runtime_guard_check() != 0) { ready = 0; return -1; }
    return 0;
}

void *imortal_guarded_alloc(size_t length) {
    if (!length || length > 65536 || imortal_runtime_guard_check() != 0) return NULL;
    size_t slot;
    for (slot = 0; slot < 16 && regions[slot].base; ++slot) {}
    if (slot == 16) return NULL;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || page > 65536) return NULL;
    size_t rounded = (length + (size_t)page - 1) / (size_t)page * (size_t)page;
    size_t mapped = rounded + 2 * (size_t)page;
    void *base = mmap(NULL, mapped, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;
    unsigned char *data = (unsigned char *)base + page;
    /* Guard pages flank a locked, non-dumpable, non-inherited region. */
    if (mprotect(data, rounded, PROT_READ | PROT_WRITE) != 0 ||
        madvise(base, mapped, MADV_DONTDUMP) != 0 ||
        madvise(base, mapped, MADV_DONTFORK) != 0 ||
        mlock(data, rounded) != 0 || imortal_runtime_guard_check() != 0) {
        /* Allocation precedes any caller secret write. */
        (void)munmap(base, mapped); return NULL;
    }
    regions[slot] = (struct region){base, data, length, mapped};
    return data;
}

int imortal_guarded_free(void *address, size_t length) {
    /* Even after a guard violation, the owner must be able to erase/free. */
    if (!ready || getpid() != owner_pid || syscall(SYS_gettid) != owner_tid) return -1;
    for (size_t i = 0; i < 16; ++i) {
        if (regions[i].data != address || regions[i].length != length || !address) continue;
        long page = sysconf(_SC_PAGESIZE);
        if (page <= 0) return -1;
        size_t inner = regions[i].mapped - 2 * (size_t)page;
        explicit_bzero(address, inner);
        if (munmap(regions[i].base, regions[i].mapped) != 0) return -1;
        regions[i] = (struct region){0}; return 0;
    }
    return -1;
}
