#define _GNU_SOURCE
#include "../provider_spawn.h"
#include "../provider_watchdog.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int fail_pidfd_flags;
int __real_fcntl(int,int,...);
int __wrap_fcntl(int fd,int command,...){
    if(command==F_GETFD){if(fail_pidfd_flags&&fd>=3&&syscall(SYS_pidfd_send_signal,fd,0,NULL,0)==0){errno=EBADF;return -1;}return __real_fcntl(fd,command);}
    if(command==F_GETFL)return __real_fcntl(fd,command);
    assert(command==F_SETFL||command==F_SETFD);va_list values;va_start(values,command);int argument=va_arg(values,int);va_end(values);return __real_fcntl(fd,command,argument);
}
static unsigned descriptors(void){unsigned n=0;for(int fd=0;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)n++;return n;}
static void await_exit(int pidfd){struct pollfd event={.fd=pidfd,.events=POLLIN};assert(poll(&event,1,3000)==1&&(event.revents&POLLIN));}
int main(void){
    /* Isolate this disposable driver from ambient WSL launcher handles. */
    for(int fd=3;fd<256;fd++)close(fd);
    setbuf(stdout,NULL);assert(geteuid()!=0);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);unsigned before=descriptors();
    /* A denied post-clone verification must leave the real child owned. */
    struct imortal_provider_child child;fail_pidfd_flags=1;int result=imortal_provider_spawn(&child);fail_pidfd_flags=0;
    if(!result)_exit(7);
    assert(result==-1&&child.pid>0&&child.pidfd>=3&&child.bootstrap>=3);assert(fcntl(child.pidfd,F_GETFD)&FD_CLOEXEC);await_exit(child.pidfd);int status;assert(waitpid(child.pid,&status,0)==child.pid&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL);close(child.pidfd);close(child.bootstrap);assert(before==descriptors());puts("post-clone-denial-retains-retirable-child-passed");
    /* Become a test-only subreaper so the orphan's actual exit can be verified. */
    int was_subreaper=0;assert(!prctl(PR_GET_CHILD_SUBREAPER,&was_subreaper)&&!prctl(PR_SET_CHILD_SUBREAPER,1));int report[2],hold[2];assert(!pipe2(report,O_CLOEXEC)&&!pipe2(hold,O_CLOEXEC));pid_t middle=fork();assert(middle>=0);
    if(!middle){
        close(report[0]);close(hold[1]);struct imortal_provider_child blocked;int spawned=imortal_provider_spawn(&blocked);assert(spawned>=0);
        if(!spawned)_exit(8); /* Reaching here without release is a failure. */
        assert(write(report[1],&blocked.pid,sizeof(blocked.pid))==sizeof(blocked.pid));char byte;ssize_t received=read(hold[0],&byte,1);_exit(received==1?9:10);
    }
    close(report[1]);close(hold[0]);pid_t blocked_pid=-1;assert(read(report[0],&blocked_pid,sizeof(blocked_pid))==sizeof(blocked_pid)&&blocked_pid>0);int blocked_fd=(int)syscall(SYS_pidfd_open,blocked_pid,0);assert(blocked_fd>=3);assert(!kill(middle,SIGKILL));assert(waitpid(middle,&status,0)==middle&&WIFSIGNALED(status));await_exit(blocked_fd);assert(waitpid(blocked_pid,&status,0)==blocked_pid);assert((WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL)||(WIFEXITED(status)&&WEXITSTATUS(status)==126));close(blocked_fd);close(report[0]);close(hold[1]);assert(!prctl(PR_SET_CHILD_SUBREAPER,was_subreaper));assert(before==descriptors());puts("parent-death-before-release-retires-child-passed");
    for(unsigned mode=0;mode<3;mode++){
        int control[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,control));int extra=mode==1?open("/dev/null",O_RDONLY|O_CLOEXEC):mode==2?dup(control[0]):-1;if(mode)assert(extra>=3);
        struct imortal_provider_child worker;int spawned=imortal_provider_spawn(&worker);assert(spawned>=0);
        if(!spawned){
            close(control[1]);int blackhole=open("/dev/null",O_RDWR|O_CLOEXEC);assert(blackhole>=3);for(int fd=0;fd<3;fd++)assert(dup2(blackhole,fd)==fd);close(blackhole);
            assert(!imortal_runtime_guard_null_standard_streams());int accepted=imortal_runtime_guard_inherited_descriptors(&control[0],1)==0;assert(accepted==(mode==0));assert(!imortal_runtime_guard_init());_exit(0);
        }
        struct imortal_provider_retirement retirement;assert(imortal_provider_watchdog(worker.pidfd,worker.bootstrap,1000,&retirement)==1&&retirement.reaped);close(worker.pidfd);close(worker.bootstrap);close(control[0]);close(control[1]);if(extra>=0)close(extra);assert(before==descriptors());printf("spawn-inventory-%s-passed\n",mode==0?"exact-control":mode==1?"undeclared-file-denied":"undeclared-alias-denied");
    }
    return 0;
}
