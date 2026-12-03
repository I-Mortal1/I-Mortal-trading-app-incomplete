#define _GNU_SOURCE
#include "../provider_spawn.h"
#include "../provider_watchdog.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static unsigned descriptors(void){unsigned n=0;for(int fd=0;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)n++;return n;}
static int inventory_fault,inventory_seen;
struct dirent *__real_readdir(DIR *);
struct dirent *__wrap_readdir(DIR *directory){
    if(inventory_fault&&inventory_seen){errno=EIO;return NULL;}
    struct dirent *entry=__real_readdir(directory);
    if(inventory_fault&&entry&&strcmp(entry->d_name,".")&&strcmp(entry->d_name,".."))inventory_seen=1;
    return entry;
}
static void *thread(void *context){int fd=*(int*)context;char byte;assert(read(fd,&byte,1)==1);return NULL;}
int main(void){
    setbuf(stdout,NULL);assert(geteuid()!=0);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    for(unsigned mode=0;mode<3;mode++){
        unsigned before=descriptors();struct imortal_provider_child child;int result=imortal_provider_spawn(&child);assert(result>=0);
        if(!result){assert(child.pid==0&&child.pidfd==-1&&child.bootstrap==-1);assert(!imortal_runtime_guard_init());if(mode==1)for(;;){struct timespec t={1,0};nanosleep(&t,NULL);}_exit(mode==2?7:0);}
        assert(child.pid>0&&child.pidfd>=3&&child.bootstrap>=3&&child.pidfd!=child.bootstrap);
        /* Before watchdog release, even the clean-exit fixture remains blocked. */
        siginfo_t status={0};assert(!waitid(P_PIDFD,(id_t)child.pidfd,&status,WEXITED|WNOHANG|WNOWAIT)&&!status.si_pid);
        struct imortal_provider_retirement retirement;assert(imortal_provider_watchdog(child.pidfd,child.bootstrap,250,&retirement)==(mode==0));
        if(!retirement.reaped){syscall(SYS_pidfd_send_signal,child.pidfd,SIGKILL,NULL,0);int code;assert(waitpid(child.pid,&code,0)==child.pid);}
        close(child.pidfd);close(child.bootstrap);assert(before==descriptors());printf("atomic-spawn-watchdog-case-%u-passed\n",mode);
    }
    struct imortal_provider_child child;unsigned before=descriptors();
    assert(imortal_provider_spawn(NULL)==-1);puts("atomic-spawn-null-output-denied");
    struct sigaction original,action={.sa_handler=SIG_IGN};assert(!sigaction(SIGCHLD,&action,&original));assert(imortal_provider_spawn(&child)==-1&&child.pidfd==-1);assert(!sigaction(SIGCHLD,&original,NULL));puts("atomic-spawn-ignored-sigchld-denied");
    action.sa_handler=SIG_DFL;action.sa_flags=SA_NOCLDWAIT;assert(!sigaction(SIGCHLD,&action,&original));assert(imortal_provider_spawn(&child)==-1);assert(!sigaction(SIGCHLD,&original,NULL));puts("atomic-spawn-no-child-wait-denied");
    pid_t missing_stdio=fork();assert(missing_stdio>=0);if(!missing_stdio){close(0);assert(imortal_provider_spawn(&child)==-1&&child.pid==-1);_exit(0);}int stdio_status;assert(waitpid(missing_stdio,&stdio_status,0)==missing_stdio&&WIFEXITED(stdio_status)&&WEXITSTATUS(stdio_status)==0);puts("atomic-spawn-missing-stdio-denied");
    int pipes[2];assert(!pipe2(pipes,O_CLOEXEC));pthread_t other;assert(!pthread_create(&other,NULL,thread,&pipes[0]));assert(imortal_provider_spawn(&child)==-1);assert(write(pipes[1],"x",1)==1&&!pthread_join(other,NULL));close(pipes[0]);close(pipes[1]);puts("atomic-spawn-multithreaded-denied");
    inventory_fault=1;assert(imortal_provider_spawn(&child)==-1&&inventory_seen&&child.pid==-1);inventory_fault=0;puts("atomic-spawn-partial-thread-inventory-error-denied");
    struct sock_filter filter[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={.len=4,.filter=filter};assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program));assert(imortal_provider_spawn(&child)==-1&&child.pid==-1&&child.pidfd==-1&&child.bootstrap==-1);assert(before==descriptors());puts("atomic-spawn-unavailable-clone3-denied-without-fallback");
    return 0;
}
