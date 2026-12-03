#define _GNU_SOURCE
#include "runtime_guard.h"
#include "test_mlock_denial.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <linux/memfd.h>
#include <signal.h>
#include <sys/utsname.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <unistd.h>

static unsigned advanced_denials;
static unsigned metadata_denials;
static void setup_denial(long number) {
    errno=0;assert(syscall(number,-1L,0L,0L,0L)==-1 && errno==EPERM);
}
static void unsafe_personality_policy(void){
    pid_t child=fork();assert(child>=0);
    if(child==0){
        int current=personality(0xffffffffUL);assert(current>=0);
        assert(personality((unsigned long)current|READ_IMPLIES_EXEC)>=0);
        assert(imortal_runtime_guard_init()==-1);
        _exit(0);
    }
    int status=0;assert(waitpid(child,&status,0)==child);
    assert(WIFEXITED(status) && WEXITSTATUS(status)==0);
    puts("read-implies-execute-profile-rejected-before-guard");
}
static void self_signal_policy(void){
    for(int mode=0;mode<3;++mode){
        pid_t child=fork();assert(child>=0);
        if(child==0){
            sigset_t empty;assert(sigemptyset(&empty)==0);
            assert(sigprocmask(SIG_SETMASK,&empty,NULL)==0);
            assert(signal(SIGTERM,SIG_DFL)!=SIG_ERR && signal(SIGABRT,SIG_DFL)!=SIG_ERR);
            assert(imortal_runtime_guard_init()==0);
            if(mode==2)abort();
            if(mode==0)(void)kill(getpid(),SIGTERM);
            else (void)syscall(SYS_tkill,syscall(SYS_gettid),SIGTERM);
            _exit(99);
        }
        int status=0;assert(waitpid(child,&status,0)==child);
        assert(WIFSIGNALED(status) && WTERMSIG(status)==(mode==2?SIGABRT:SIGTERM));
    }
    puts("three-owned-child-self-termination-and-abort-cases-pass");
}
static void standard_stream_policy(void) {
    for(int scenario=0;scenario<11;++scenario){
        pid_t child=fork();assert(child>=0);
        if(child==0){
            int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);
            for(int fd=0;fd<3;++fd)assert(dup2(null,fd)==fd);
            assert(close(null)==0);
            if(scenario>=1 && scenario<=3){
                int pipes[2];assert(pipe(pipes)==0);int fd=scenario-1;
                assert(dup2(pipes[fd==0?0:1],fd)==fd);
                assert(close(pipes[0])==0);assert(close(pipes[1])==0);
            }else if(scenario>=4 && scenario<=6){
                assert(close(scenario-4)==0);
            }else if(scenario>=7 && scenario<=9){
                int fd=scenario-7;
                int wrong=open("/dev/null",fd==0?O_WRONLY:O_RDONLY);assert(wrong>=3);
                assert(dup2(wrong,fd)==fd);assert(close(wrong)==0);
            }else if(scenario==10){
                FILE *regular=tmpfile();assert(regular);
                assert(dup2(fileno(regular),1)==1);assert(fclose(regular)==0);
            }
            assert(imortal_runtime_guard_null_standard_streams()==(scenario==0?0:-1));
            _exit(0);
        }
        int status=0;assert(waitpid(child,&status,0)==child);
        assert(WIFEXITED(status) && WEXITSTATUS(status)==0);
    }
    puts("null-stdio-check-positive-and-ten-rejections-passed");
}
static void denied_advanced(long number) {
    /* Invalid, non-operative arguments: even a broken filter must not mount,
     * enter another namespace, create a ring or acquire a descriptor. */
    errno=0;assert(syscall(number,-1L,0L,0L,0L,0L,0L)==-1 && errno==EPERM);
    ++advanced_denials;
}

static void mapping_flags(void *address) {
    FILE *file = fopen("/proc/self/smaps", "r"); assert(file);
    char line[1024]; int selected = 0, found = 0;
    unsigned long start, end;
    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line, "%lx-%lx", &start, &end) == 2)
            selected = (uintptr_t)address >= start && (uintptr_t)address < end;
        if (selected && strncmp(line, "VmFlags:", 8) == 0) {
            assert(strstr(line, " lo ")); /* mlocked */
            assert(strstr(line, " dd ")); /* excluded from core dumps */
            assert(strstr(line, " dc ")); /* excluded from fork */
            found = 1; break;
        }
    }
    assert(fclose(file) == 0); assert(found);
}

int main(int argc, char **argv) {
    unsafe_personality_policy();
    self_signal_policy();
    standard_stream_policy();
    assert(imortal_runtime_guard_check() == -1);
    assert(imortal_guarded_alloc(64) == NULL);
    if (argc == 2 && strcmp(argv[1], "deny-lock") == 0) {
        struct rlimit limit = {0, 0}; assert(setrlimit(RLIMIT_MEMLOCK, &limit) == 0);
        assert(imortal_runtime_guard_init() == -1);
        assert(imortal_guarded_alloc(64) == NULL);
        puts("memory-lock-failure-denied-without-fallback"); return 0;
    }
    assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==0);
    int declared=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(declared>=3);
    assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==-1);
    assert(fcntl(declared,F_GETFD)>=0); /* Audit never closes the rejected handle. */
    assert(imortal_runtime_guard_inherited_descriptors(&declared,1)==0);
    int extra=dup(declared);assert(extra>=3);
    assert(imortal_runtime_guard_inherited_descriptors(&declared,1)==-1);
    int both[2]={declared,extra};assert(imortal_runtime_guard_inherited_descriptors(both,2)==0);
    both[1]=declared;assert(imortal_runtime_guard_inherited_descriptors(both,2)==-1);
    assert(close(extra)==0);assert(close(declared)==0);
    assert(imortal_runtime_guard_inherited_descriptors(&declared,1)==-1);
    assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==0);
    puts("inherited-descriptor-inventory-denies-extra-duplicate-and-closed-handles");
    /* Prove these calls are usable BEFORE the new filter using only our own
     * public synthetic byte, so their later denial is not inherited policy. */
    char public_byte='A',copy='B';
    struct iovec local={&copy,1},remote={&public_byte,1};
#ifdef SYS_process_vm_readv
    assert(syscall(SYS_process_vm_readv,getpid(),&local,1,&remote,1,0)==1 && copy=='A');
#endif
#ifdef SYS_process_vm_writev
    copy='C';assert(syscall(SYS_process_vm_writev,getpid(),&local,1,&remote,1,0)==1 && public_byte=='C');
#endif
    /* Public local-only probes: no bind, connect, DNS or Internet requests.
     * Prove socket creation and inherited IPC work before applying our filter. */
    int internet=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);assert(internet>=0);
    assert(close(internet)==0);
    internet=socket(AF_INET6,SOCK_STREAM|SOCK_CLOEXEC,0);assert(internet>=0);
    assert(close(internet)==0);
    int private_channel[2];
    assert(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,private_channel)==0);
    int queued=123;
    assert(ioctl(private_channel[0],FIONREAD,&queued)==0 && queued==0);
    const long setup_calls[]={SYS_connect,SYS_bind,SYS_listen,SYS_accept,SYS_accept4};
    for(size_t i=0;i<sizeof(setup_calls)/sizeof(setup_calls[0]);++i){
        errno=0;assert(syscall(setup_calls[i],-1L,0L,0L,0L)==-1 && errno==EBADF);
    }
    FILE *metadata_file=tmpfile();assert(metadata_file);
    int metadata_fd=fileno(metadata_file);assert(metadata_fd>=3);
    assert(fchmod(metadata_fd,0640)==0 && fchmod(metadata_fd,0600)==0);
    assert(fcntl(metadata_fd,F_SETFD,0)==0);
    assert(fcntl(metadata_fd,F_SETFL,fcntl(metadata_fd,F_GETFL))==0);
    assert(fcntl(private_channel[0],F_SETOWN,getpid())==0);
    assert(fcntl(private_channel[0],F_SETOWN,0)==0);
    /* Public zero-length memory file baseline, closed before confinement.
     * No shared-memory segment, queue, semaphore or keyring entry is created. */
    int public_memory_file=(int)syscall(SYS_memfd_create,"public-empty-fixture",MFD_CLOEXEC);
    assert(public_memory_file>=3);assert(close(public_memory_file)==0);
    pid_t parent_pid=getppid(),self_pid=getpid(),self_tid=(pid_t)syscall(SYS_gettid);
    assert(parent_pid>1 && parent_pid!=self_pid);
    /* Signal zero performs permission/existence checks only; no signal is sent. */
    assert(kill(parent_pid,0)==0);
    assert(syscall(SYS_tkill,parent_pid,0)==0);
    assert(syscall(SYS_tgkill,parent_pid,parent_pid,0)==0);
    struct utsname public_system;
    assert(syscall(SYS_uname,&public_system)==0);
    assert(syscall(SYS_getpriority,0,0)>=0);
    errno=0;assert(syscall(0x3fffffffL,0L,0L,0L)==-1 && errno==ENOSYS);
    assert(prctl(PR_SET_NAME,"public-fixture",0,0,0)==0);
    void *public_mapping=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(public_mapping!=MAP_FAILED);*(char*)public_mapping='P';
    assert(mprotect(public_mapping,4096,PROT_READ|PROT_EXEC)==0);
    assert(mprotect(public_mapping,4096,PROT_READ|PROT_WRITE)==0);
    assert(madvise(public_mapping,4096,MADV_DONTDUMP)==0 && madvise(public_mapping,4096,MADV_DODUMP)==0);
    assert(madvise(public_mapping,4096,MADV_DONTFORK)==0 && madvise(public_mapping,4096,MADV_DOFORK)==0);
    void *public_shared=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    assert(public_shared!=MAP_FAILED);assert(munmap(public_shared,4096)==0);
    int initial_personality=personality(0xffffffffUL);assert(initial_personality>=0);
    assert(imortal_runtime_guard_init() == 0);
    unsigned memory_denials=0;
#define DENIED_MEMORY_MAP(addr,prot,flags) do { errno=0;assert(syscall(SYS_mmap,(addr),4096,(prot),(flags),-1L,0L)==-1 && errno==EPERM);++memory_denials; } while(0)
    DENIED_MEMORY_MAP(NULL,PROT_READ|PROT_EXEC,MAP_PRIVATE|MAP_ANONYMOUS);
    DENIED_MEMORY_MAP(NULL,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE|MAP_ANONYMOUS);
    DENIED_MEMORY_MAP(NULL,UINT64_C(0x100000000)|PROT_READ,MAP_PRIVATE|MAP_ANONYMOUS);
    DENIED_MEMORY_MAP(NULL,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS);
    DENIED_MEMORY_MAP(NULL,PROT_READ,MAP_PRIVATE);
    DENIED_MEMORY_MAP(public_mapping,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED);
    DENIED_MEMORY_MAP(NULL,PROT_READ,UINT64_C(0x100000000)|MAP_PRIVATE|MAP_ANONYMOUS);
#undef DENIED_MEMORY_MAP
    errno=0;assert(mprotect(public_mapping,4096,PROT_READ|PROT_EXEC)==-1 && errno==EPERM);++memory_denials;
    errno=0;assert(mprotect(public_mapping,4096,PROT_READ|PROT_WRITE|PROT_EXEC)==-1 && errno==EPERM);++memory_denials;
    errno=0;assert(syscall(SYS_mprotect,public_mapping,4096,UINT64_C(0x100000000)|PROT_READ)==-1 && errno==EPERM);++memory_denials;
    assert(*(char*)public_mapping=='P');
    assert(mprotect(public_mapping,4096,PROT_NONE)==0);
    assert(mprotect(public_mapping,4096,PROT_READ|PROT_WRITE)==0);
    assert(madvise(public_mapping,4096,MADV_DONTDUMP)==0);
    assert(madvise(public_mapping,4096,MADV_DONTFORK)==0);
    errno=0;assert(madvise(public_mapping,4096,MADV_DODUMP)==-1 && errno==EPERM);++memory_denials;
    errno=0;assert(madvise(public_mapping,4096,MADV_DOFORK)==-1 && errno==EPERM);++memory_denials;
    errno=0;assert(madvise(public_mapping,4096,0x7fffffff)==-1 && errno==EPERM);++memory_denials;
    errno=0;assert(syscall(SYS_mremap,0L,0L,0L,0L)==-1 && errno==EPERM);++memory_denials;
    errno=0;assert(syscall(SYS_personality,(unsigned long)initial_personality|READ_IMPLIES_EXEC)==-1 && errno==EPERM);++memory_denials;
    mapping_flags(public_mapping);
    assert(munmap(public_mapping,4096)==0);
    printf("memory-argument-denials=%u-private-nonexec-locked-memory-preserved\n",memory_denials);
    assert(prctl(PR_GET_DUMPABLE,0,0,0,0)==0);
    assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);
    assert(prctl(PR_GET_SECCOMP,0,0,0,0)==SECCOMP_MODE_FILTER);
    assert(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0);
    unsigned prctl_denials=0;
#ifdef PR_SET_NAME
    errno=0;assert(syscall(SYS_prctl,PR_SET_NAME,(unsigned long)"blocked-fixture",0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_GET_NAME
    errno=0;assert(syscall(SYS_prctl,PR_GET_NAME,(unsigned long)public_system.sysname,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_PDEATHSIG
    errno=0;assert(syscall(SYS_prctl,PR_SET_PDEATHSIG,0,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_PTRACER
    errno=0;assert(syscall(SYS_prctl,PR_SET_PTRACER,0,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_VMA
    errno=0;assert(syscall(SYS_prctl,PR_SET_VMA,0,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_MM
    errno=0;assert(syscall(SYS_prctl,PR_SET_MM,0,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_DUMPABLE
    errno=0;assert(syscall(SYS_prctl,PR_SET_DUMPABLE,0,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_DUMPABLE
    errno=0;assert(syscall(SYS_prctl,PR_SET_DUMPABLE,1,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_NO_NEW_PRIVS
    errno=0;assert(syscall(SYS_prctl,PR_SET_NO_NEW_PRIVS,0,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_NO_NEW_PRIVS
    errno=0;assert(syscall(SYS_prctl,PR_SET_NO_NEW_PRIVS,UINT64_C(0x100000000)|1,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_SECCOMP
    errno=0;assert(syscall(SYS_prctl,PR_SET_SECCOMP,0,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_SECCOMP
    errno=0;assert(syscall(SYS_prctl,PR_SET_SECCOMP,SECCOMP_MODE_STRICT,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
#ifdef PR_SET_SECCOMP
    errno=0;assert(syscall(SYS_prctl,PR_SET_SECCOMP,UINT64_C(0x100000000)|SECCOMP_MODE_FILTER,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
#endif
    errno=0;assert(syscall(SYS_prctl,UINT64_C(0x100000000)|PR_GET_DUMPABLE,0L,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
    errno=0;assert(syscall(SYS_prctl,0x7fffffffL,0L,0L,0L,0L)==-1 && errno==EPERM);++prctl_denials;
    assert(syscall(SYS_getgid)>=0);
    struct sock_filter additional_filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_getgid,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog additional_program={4,additional_filter};
    assert(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&additional_program,0,0)==0);
    errno=0;assert(syscall(SYS_getgid)==-1 && errno==EPERM);
    assert(imortal_runtime_guard_check()==0);
    printf("prctl-closed-mode-denials=%u-five-required-operations-allowed\n",prctl_denials);
    errno=0;assert(syscall(SYS_uname,&public_system)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_getpriority,0,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(0x3fffffffL,0L,0L,0L)==-1 && errno==EPERM);
    struct rlimit self_limit;
    assert(getrlimit(RLIMIT_CORE,&self_limit)==0);
    assert(syscall(SYS_prlimit64,self_pid,RLIMIT_CORE,NULL,&self_limit)==0);
    errno=0;assert(syscall(SYS_prlimit64,parent_pid,RLIMIT_CORE,NULL,&self_limit)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_prlimit64,UINT64_C(0x100000000)|(uint32_t)self_pid,RLIMIT_CORE,NULL,&self_limit)==-1 && errno==EPERM);
    puts("default-deny-three-unlisted-calls-and-two-foreign-limit-controls-pass");
    unsigned limit_denials=0;
    errno=0;assert(setrlimit(RLIMIT_CORE,&self_limit)==-1 && errno==EPERM);++limit_denials;
    errno=0;assert(syscall(SYS_prlimit64,0,RLIMIT_CORE,&self_limit,NULL)==-1 && errno==EPERM);++limit_denials;
    errno=0;assert(syscall(SYS_prlimit64,self_pid,RLIMIT_CORE,&self_limit,NULL)==-1 && errno==EPERM);++limit_denials;
    errno=0;assert(syscall(SYS_prlimit64,0,RLIMIT_CORE,UINT64_C(0x100000000),NULL)==-1 && errno==EPERM);++limit_denials;
#ifdef SYS_setrlimit
    errno=0;assert(syscall(SYS_setrlimit,RLIMIT_CORE,&self_limit)==-1 && errno==EPERM);++limit_denials;
#endif
    assert(getrlimit(RLIMIT_CORE,&self_limit)==0 && self_limit.rlim_cur==0 && self_limit.rlim_max==0);
    printf("resource-limit-write-denials=%u-self-queries-preserved\n",limit_denials);

    assert(kill(self_pid,0)==0);
    assert(syscall(SYS_tkill,self_tid,0)==0);
    assert(syscall(SYS_tgkill,self_pid,self_tid,0)==0);
    errno=0;assert(kill(parent_pid,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_tkill,parent_pid,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_tgkill,parent_pid,parent_pid,0)==-1 && errno==EPERM);
    errno=0;assert(kill(0,0)==-1 && errno==EPERM);
    errno=0;assert(kill(-1,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_tgkill,self_pid,parent_pid,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_kill,UINT64_C(0x100000000)|(uint32_t)self_pid,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_tkill,UINT64_C(0x100000000)|(uint32_t)self_tid,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_tgkill,UINT64_C(0x100000000)|(uint32_t)self_pid,self_tid,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_tgkill,self_pid,UINT64_C(0x100000000)|(uint32_t)self_tid,0)==-1 && errno==EPERM);
    unsigned process_denials=10;
#ifdef SYS_rt_sigqueueinfo
    setup_denial(SYS_rt_sigqueueinfo);++process_denials;
#endif
#ifdef SYS_rt_tgsigqueueinfo
    setup_denial(SYS_rt_tgsigqueueinfo);++process_denials;
#endif
#ifdef SYS_pidfd_send_signal
    setup_denial(SYS_pidfd_send_signal);++process_denials;
#endif
#ifdef SYS_process_madvise
    setup_denial(SYS_process_madvise);++process_denials;
#endif
#ifdef SYS_process_mrelease
    setup_denial(SYS_process_mrelease);++process_denials;
#endif
    printf("process-signal-control-denials=%u-three-self-zero-probes-allowed\n",process_denials);
    unsigned ipc_denials=0;
    /* Invalid handles/pointers or lookup-only arguments. If filtering failed,
     * these probes must not create persistent IPC objects or keyring entries. */
#ifdef SYS_memfd_create
    setup_denial(SYS_memfd_create);++ipc_denials;
#endif
#ifdef SYS_memfd_secret
    setup_denial(SYS_memfd_secret);++ipc_denials;
#endif
#ifdef SYS_shmget
    setup_denial(SYS_shmget);++ipc_denials;
#endif
#ifdef SYS_shmat
    setup_denial(SYS_shmat);++ipc_denials;
#endif
#ifdef SYS_shmdt
    setup_denial(SYS_shmdt);++ipc_denials;
#endif
#ifdef SYS_shmctl
    setup_denial(SYS_shmctl);++ipc_denials;
#endif
#ifdef SYS_msgget
    setup_denial(SYS_msgget);++ipc_denials;
#endif
#ifdef SYS_msgsnd
    setup_denial(SYS_msgsnd);++ipc_denials;
#endif
#ifdef SYS_msgrcv
    setup_denial(SYS_msgrcv);++ipc_denials;
#endif
#ifdef SYS_msgctl
    setup_denial(SYS_msgctl);++ipc_denials;
#endif
#ifdef SYS_semget
    setup_denial(SYS_semget);++ipc_denials;
#endif
#ifdef SYS_semop
    setup_denial(SYS_semop);++ipc_denials;
#endif
#ifdef SYS_semtimedop
    setup_denial(SYS_semtimedop);++ipc_denials;
#endif
#ifdef SYS_semctl
    setup_denial(SYS_semctl);++ipc_denials;
#endif
#ifdef SYS_mq_open
    setup_denial(SYS_mq_open);++ipc_denials;
#endif
#ifdef SYS_mq_unlink
    setup_denial(SYS_mq_unlink);++ipc_denials;
#endif
#ifdef SYS_mq_timedsend
    setup_denial(SYS_mq_timedsend);++ipc_denials;
#endif
#ifdef SYS_mq_timedreceive
    setup_denial(SYS_mq_timedreceive);++ipc_denials;
#endif
#ifdef SYS_mq_notify
    setup_denial(SYS_mq_notify);++ipc_denials;
#endif
#ifdef SYS_mq_getsetattr
    setup_denial(SYS_mq_getsetattr);++ipc_denials;
#endif
#ifdef SYS_add_key
    setup_denial(SYS_add_key);++ipc_denials;
#endif
#ifdef SYS_request_key
    setup_denial(SYS_request_key);++ipc_denials;
#endif
#ifdef SYS_keyctl
    setup_denial(SYS_keyctl);++ipc_denials;
#endif
    printf("kernel-ipc-keyring-memory-file-denials=%u\n",ipc_denials);
    assert(fcntl(metadata_fd,F_GETFL)>=0);
    assert(fcntl(metadata_fd,F_SETFD,FD_CLOEXEC)==0);
    assert(fcntl(metadata_fd,F_GETFD)==FD_CLOEXEC);
    errno=0;assert(fcntl(metadata_fd,F_SETFD,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_fcntl,metadata_fd,F_SETFD,UINT64_C(0x100000000)|FD_CLOEXEC)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_fcntl,metadata_fd,UINT64_C(0x100000000)|F_GETFD,0)==-1 && errno==EPERM);
    errno=0;assert(fcntl(metadata_fd,F_SETFL,O_NONBLOCK)==-1 && errno==EPERM);
    errno=0;assert(fcntl(private_channel[0],F_SETOWN,getpid())==-1 && errno==EPERM);
    errno=0;assert(fcntl(private_channel[0],F_GETOWN)==-1 && errno==EPERM);
    errno=0;assert(fcntl(metadata_fd,F_DUPFD,0)==-1 && errno==EPERM);
    errno=0;assert(fcntl(metadata_fd,F_DUPFD_CLOEXEC,0)==-1 && errno==EPERM);
    errno=0;assert(syscall(SYS_fcntl,metadata_fd,0x7fffffff,0)==-1 && errno==EPERM);
    assert(fcntl(metadata_fd,F_GETFD)==FD_CLOEXEC);
    puts("fcntl-three-allowed-operations-nine-rejections-pass");
    queued=123;errno=0;
    assert(ioctl(private_channel[0],FIONREAD,&queued)==-1 && errno==EPERM && queued==123);
    errno=0;assert(syscall(SYS_ioctl,-1L,0L,0L)==-1 && errno==EPERM);
    puts("ioctl-real-socket-and-invalid-handle-denied-positive-baseline-verified");
    assert(fchmod(metadata_fd,0600)==0); /* Required sealed-store operation. */
    errno=0;assert(fchmod(metadata_fd,0755)==-1 && errno==EPERM);++metadata_denials;
    errno=0;assert(syscall(SYS_fchmod,metadata_fd,UINT64_C(0x100000000)|0600)==-1 && errno==EPERM);++metadata_denials;
#ifdef SYS_chmod
    setup_denial(SYS_chmod);++metadata_denials;
#endif
#ifdef SYS_fchmodat
    setup_denial(SYS_fchmodat);++metadata_denials;
#endif
#ifdef SYS_fchmodat2
    setup_denial(SYS_fchmodat2);++metadata_denials;
#endif
#ifdef SYS_chown
    setup_denial(SYS_chown);++metadata_denials;
#endif
#ifdef SYS_lchown
    setup_denial(SYS_lchown);++metadata_denials;
#endif
#ifdef SYS_fchown
    setup_denial(SYS_fchown);++metadata_denials;
#endif
#ifdef SYS_fchownat
    setup_denial(SYS_fchownat);++metadata_denials;
#endif
#ifdef SYS_utime
    setup_denial(SYS_utime);++metadata_denials;
#endif
#ifdef SYS_utimes
    setup_denial(SYS_utimes);++metadata_denials;
#endif
#ifdef SYS_futimesat
    setup_denial(SYS_futimesat);++metadata_denials;
#endif
#ifdef SYS_utimensat
    setup_denial(SYS_utimensat);++metadata_denials;
#endif
#ifdef SYS_setxattr
    setup_denial(SYS_setxattr);++metadata_denials;
#endif
#ifdef SYS_lsetxattr
    setup_denial(SYS_lsetxattr);++metadata_denials;
#endif
#ifdef SYS_fsetxattr
    setup_denial(SYS_fsetxattr);++metadata_denials;
#endif
#ifdef SYS_removexattr
    setup_denial(SYS_removexattr);++metadata_denials;
#endif
#ifdef SYS_lremovexattr
    setup_denial(SYS_lremovexattr);++metadata_denials;
#endif
#ifdef SYS_fremovexattr
    setup_denial(SYS_fremovexattr);++metadata_denials;
#endif
#ifdef SYS_setxattrat
    setup_denial(SYS_setxattrat);++metadata_denials;
#endif
#ifdef SYS_removexattrat
    setup_denial(SYS_removexattrat);++metadata_denials;
#endif
    assert(fclose(metadata_file)==0);
    printf("metadata-write-denials=%u-exact-private-mode-allowed\n",metadata_denials);
    const int families[]={AF_INET,AF_INET6,AF_UNIX};
    for(size_t i=0;i<sizeof(families)/sizeof(families[0]);++i){
        errno=0;assert(socket(families[i],SOCK_STREAM|SOCK_CLOEXEC,0)==-1 && errno==EPERM);
    }
    int denied_pair[2]={-1,-1};errno=0;
    assert(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,denied_pair)==-1 && errno==EPERM);
    assert(denied_pair[0]==-1 && denied_pair[1]==-1);
    for(size_t i=0;i<sizeof(setup_calls)/sizeof(setup_calls[0]);++i)setup_denial(setup_calls[i]);
    char public_marker='P',received=0;
    assert(send(private_channel[0],&public_marker,1,MSG_NOSIGNAL)==1);
    assert(recv(private_channel[1],&received,1,0)==1 && received==public_marker);
    assert(close(private_channel[0])==0);assert(close(private_channel[1])==0);
    puts("nine-socket-setup-denials-and-existing-private-ipc-pass");
    assert(imortal_runtime_guard_init() == -1);
    assert(imortal_guarded_alloc(0) == NULL);
    assert(imortal_guarded_alloc(65537) == NULL);
    void *regions[16];
    for (size_t i = 0; i < 16; ++i) {
        regions[i] = imortal_guarded_alloc(64); assert(regions[i]);
        /* Public synthetic fill only, never a real key/seed. */
        memset(regions[i], 0x51, 64); mapping_flags(regions[i]);
    }
    assert(imortal_guarded_alloc(64) == NULL);
    assert(imortal_guarded_free(regions[0], 63) == -1);
    errno = 0; assert(syscall(SYS_clone, 0, NULL, NULL, NULL, 0) == -1 && errno == EPERM);
#ifdef SYS_fork
    errno = 0; assert(syscall(SYS_fork) == -1 && errno == EPERM);
#endif
    errno = 0; assert(syscall(SYS_execve, "/nonexistent", NULL, NULL) == -1 && errno == EPERM);
    errno = 0; assert(syscall(SYS_munlockall) == -1 && errno == EPERM);
#ifdef SYS_process_vm_readv
    errno=0;assert(syscall(SYS_process_vm_readv,getpid(),&local,1,&remote,1,0)==-1 && errno==EPERM);++advanced_denials;
#endif
#ifdef SYS_process_vm_writev
    errno=0;assert(syscall(SYS_process_vm_writev,getpid(),&local,1,&remote,1,0)==-1 && errno==EPERM);++advanced_denials;
#endif
#ifdef SYS_pidfd_getfd
    denied_advanced(SYS_pidfd_getfd);
#endif
#ifdef SYS_kcmp
    denied_advanced(SYS_kcmp);
#endif
#ifdef SYS_bpf
    denied_advanced(SYS_bpf);
#endif
#ifdef SYS_perf_event_open
    denied_advanced(SYS_perf_event_open);
#endif
#ifdef SYS_userfaultfd
    denied_advanced(SYS_userfaultfd);
#endif
#ifdef SYS_io_uring_setup
    denied_advanced(SYS_io_uring_setup);
#endif
#ifdef SYS_io_uring_enter
    denied_advanced(SYS_io_uring_enter);
#endif
#ifdef SYS_io_uring_register
    denied_advanced(SYS_io_uring_register);
#endif
#ifdef SYS_unshare
    denied_advanced(SYS_unshare);
#endif
#ifdef SYS_setns
    denied_advanced(SYS_setns);
#endif
#ifdef SYS_mount
    denied_advanced(SYS_mount);
#endif
#ifdef SYS_umount2
    denied_advanced(SYS_umount2);
#endif
#ifdef SYS_pivot_root
    denied_advanced(SYS_pivot_root);
#endif
#ifdef SYS_chroot
    denied_advanced(SYS_chroot);
#endif
#ifdef SYS_open_by_handle_at
    denied_advanced(SYS_open_by_handle_at);
#endif
#ifdef SYS_name_to_handle_at
    denied_advanced(SYS_name_to_handle_at);
#endif
    assert(public_byte=='C');
    printf("advanced-process-descriptor-namespace-denials=%u\n",advanced_denials);
    for (size_t i = 0; i < 16; ++i) assert(imortal_guarded_free(regions[i], 64) == 0);
    assert(imortal_guarded_free(regions[0], 64) == -1);
    /* Guard changes deny new operations; erasure remains possible for owner. */
    void *data = imortal_guarded_alloc(64); assert(data);
    errno = 0; assert(prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) == -1 && errno == EPERM);
    assert(imortal_runtime_guard_check() == 0);
    inject_mlock_denial();
    assert(imortal_runtime_guard_check() == -1);
    assert(imortal_guarded_alloc(64) == NULL);
    assert(imortal_guarded_free(data, 64) == 0);
    puts("process-and-region-guards-pass-no-keys-created");
    return 0;
}
