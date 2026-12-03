/* I_Mortal operator-only public syscall fixture. Never ship to model workers. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static int checks;
static void denied(long result,int expected) {
    if(result!=-1 || errno!=expected) _exit(20);
    checks++;
}
static void *thread(void *unused) {
    (void)unused;
    errno=0; denied(syscall(SYS_execve,"/I_Mortal-not-present",NULL,NULL),EPERM);
    return NULL;
}
int main(int argc,char **argv) {
    if(getuid()==0 || geteuid()==0 || getenv("LD_PRELOAD") || prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1) return 10;
    if(argc==2) {
        if(strcmp(argv[1],"x32")==0) syscall(SYS_getpid|0x40000000U);
        else if(strcmp(argv[1],"i386")==0) {
            int result;
            __asm__ volatile("int $0x80":"=a"(result):"a"(20):"memory");
            (void)result;
        }
        return 19; /* Both unsupported ABIs must terminate with SIGSYS. */
    }
    if(argc!=1)return 19;
    checks++;
    /* If containment fails, immediately retire only this fixture's own child. */
    long child=syscall(SYS_fork);
    if(child==0) _exit(21);
    if(child>0){waitpid((pid_t)child,NULL,0);return 22;}
    denied(child,EPERM);
    denied(syscall(SYS_vfork),EPERM);
    denied(syscall(SYS_clone,(unsigned long)SIGCHLD,NULL,NULL,NULL,0),EPERM);
    denied(syscall(SYS_clone,((unsigned long)1<<32)|SIGCHLD,NULL,NULL,NULL,0),EPERM);
    denied(syscall(SYS_clone,CLONE_VM|CLONE_THREAD|CLONE_SIGHAND,NULL,NULL,NULL,0),EPERM);
    struct clone_args args={.exit_signal=SIGCHLD};
    denied(syscall(SYS_clone3,&args,sizeof(args)),ENOSYS);
    denied(syscall(SYS_execve,"/I_Mortal-not-present",NULL,NULL),EPERM);
    denied(syscall(SYS_execveat,-1,"",NULL,NULL,0),EPERM);
    denied(syscall(SYS_ptrace,0,0,0,0),EPERM);
    denied(syscall(SYS_process_vm_readv,getpid(),NULL,0,NULL,0,0),EPERM);
    denied(syscall(SYS_process_vm_writev,getpid(),NULL,0,NULL,0,0),EPERM);
    denied(syscall(SYS_pidfd_getfd,-1,0,0),EPERM);
    denied(syscall(SYS_socket,2,1,0),EPERM);
    denied(syscall(SYS_socketpair,1,1,0,NULL),EPERM);
    denied(syscall(SYS_unshare,0),EPERM);
    denied(syscall(SYS_setns,-1,0),EPERM);
    denied(syscall(SYS_mount,NULL,NULL,NULL,0,NULL),EPERM);
    denied(syscall(SYS_umount2,"/I_Mortal-not-present",0),EPERM);
    denied(syscall(SYS_pivot_root,NULL,NULL),EPERM);
    denied(syscall(SYS_chroot,"/I_Mortal-not-present"),EPERM);
    denied(syscall(SYS_bpf,-1,NULL,0),EPERM);
    denied(syscall(SYS_perf_event_open,NULL,0,-1,-1,0),EPERM);
    denied(syscall(SYS_userfaultfd,0),EPERM);
    denied(syscall(SYS_io_uring_setup,0,NULL),EPERM);
    denied(syscall(SYS_io_uring_enter,-1,0,0,0,NULL,0),EPERM);
    denied(syscall(SYS_io_uring_register,-1,0,NULL,0),EPERM);
    denied(syscall(SYS_keyctl,-1,0,0,0,0),EPERM);
    denied(syscall(SYS_add_key,NULL,NULL,NULL,0,0),EPERM);
    denied(syscall(SYS_request_key,NULL,NULL,NULL,0),EPERM);
    /* Fixed public invalid arguments only. These calls cannot request another
     * identity/capability even if a diagnostic filter is accidentally absent. */
    denied(syscall(SYS_setuid,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setgid,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setreuid,(unsigned int)-1,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setregid,(unsigned int)-1,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setresuid,(unsigned int)-1,(unsigned int)-1,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setresgid,(unsigned int)-1,(unsigned int)-1,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setfsuid,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setfsgid,(unsigned int)-1),EPERM);
    denied(syscall(SYS_setgroups,1,NULL),EPERM);
    denied(syscall(SYS_capset,NULL,NULL),EPERM);
    pthread_t t;
    if(pthread_create(&t,NULL,thread,NULL)!=0 || pthread_join(t,NULL)!=0)return 23;
    checks++;
    printf("{\"checks\":%d,\"thread_created_and_inherited_filter\":true,\"uid\":%d}\n",checks,getuid());
    return 0;
}
