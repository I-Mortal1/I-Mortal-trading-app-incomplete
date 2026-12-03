#define _GNU_SOURCE
#include "../provider_supervisor.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int flags_fault,reap_fault;
int __real_fcntl(int,int,...);
int __wrap_fcntl(int fd,int command,...){
    if(command==F_GETFD){if(flags_fault&&fd>=3&&syscall(SYS_pidfd_send_signal,fd,0,NULL,0)==0){errno=EBADF;return -1;}return __real_fcntl(fd,command);}
    if(command==F_GETFL)return __real_fcntl(fd,command);
    assert(command==F_SETFL||command==F_SETFD);va_list values;va_start(values,command);int argument=va_arg(values,int);va_end(values);return __real_fcntl(fd,command,argument);
}
int __real_waitid(idtype_t,id_t,siginfo_t *,int);
int __wrap_waitid(idtype_t kind,id_t id,siginfo_t *status,int flags){
    if(reap_fault&&!(flags&WNOWAIT)){errno=EAGAIN;return -1;}
    return __real_waitid(kind,id,status,flags);
}
static unsigned descriptors(void){unsigned n=0;for(int fd=0;fd<256;fd++)if(__real_fcntl(fd,F_GETFD)>=0)n++;return n;}
struct preparation {struct imortal_provider_supervision *state;int report[2],result,calls;};
static int never_released(void *context){struct preparation *p=context;assert(write(p->report[1],"x",1)==1);return 1;}
static int deny_preparation(void *context){
    struct preparation *p=context;p->calls++;
    siginfo_t status={0};assert(!waitid(P_PIDFD,(id_t)p->state->child.pidfd,&status,WEXITED|WNOHANG|WNOWAIT)&&!status.si_pid);
    return p->result;
}
static int entry(void *context){
    unsigned mode=*(unsigned *)context;
    int blackhole=open("/dev/null",O_RDWR|O_CLOEXEC);assert(blackhole>=3);
    for(int fd=0;fd<3;fd++)assert(dup2(blackhole,fd)==fd);
    close(blackhole);
    assert(!imortal_runtime_guard_null_standard_streams());
    assert(!imortal_runtime_guard_inherited_descriptors(NULL,0));
    assert(!imortal_runtime_guard_init());
    if(mode==3)raise(SIGKILL);
    if(mode==4||mode==5)for(;;){struct timespec pause={1,0};nanosleep(&pause,NULL);}
    return mode==0?1:mode==2?2:0;
}
static void finish(struct imortal_provider_supervision *state){
    if(state->child.pid<=0)return;
    if(!state->retirement.reaped){
        assert(state->child.pidfd>=3&&state->child.bootstrap>=3);
        struct pollfd event={.fd=state->child.pidfd,.events=POLLIN};assert(poll(&event,1,3000)==1&&(event.revents&POLLIN));
        int status;assert(waitpid(state->child.pid,&status,0)==state->child.pid);
        close(state->child.pidfd);close(state->child.bootstrap);
    }else assert(state->child.pidfd==-1&&state->child.bootstrap==-1);
}
int main(void){
    for(int fd=3;fd<256;fd++)close(fd);
    setbuf(stdout,NULL);assert(geteuid()!=0);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
    assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);unsigned before=descriptors();
    const char *labels[]={"clean-is-lifecycle-only","denial","non-one-return","signal-death","stalled-entry","pending-reap-retains-ownership"};
    for(unsigned mode=0;mode<6;mode++){
        struct imortal_provider_supervision state={0};reap_fault=mode==5;
        assert(imortal_provider_supervise(&state,250,entry,NULL,&mode)==(mode==0));reap_fault=0;
        assert(state.used==1&&state.completed==(mode==0)&&state.child.pid>0);
        if(mode==5){
            assert(!state.retirement.reaped&&state.retirement.kill_requested);
            int fd=state.child.pidfd,bootstrap=state.child.bootstrap;pid_t pid=state.child.pid;
            assert(!imortal_provider_supervise(&state,250,entry,NULL,&mode));
            assert(state.child.pid==pid&&state.child.pidfd==fd&&state.child.bootstrap==bootstrap);
        }
        finish(&state);assert(!state.cleanup_uncertain);assert(before==descriptors());printf("supervisor-%s-passed\n",labels[mode]);
    }
    struct imortal_provider_supervision state={0};unsigned mode=0;
    assert(!imortal_provider_supervise(NULL,250,entry,NULL,&mode));puts("supervisor-null-state-denied");
    assert(!imortal_provider_supervise(&state,249,entry,NULL,&mode)&&state.child.pid==-1);puts("supervisor-short-timeout-denied");
    state=(struct imortal_provider_supervision){0};assert(!imortal_provider_supervise(&state,15001,entry,NULL,&mode)&&state.child.pid==-1);puts("supervisor-long-timeout-denied");
    state=(struct imortal_provider_supervision){0};assert(!imortal_provider_supervise(&state,250,NULL,NULL,&mode)&&state.child.pid==-1);puts("supervisor-null-entry-denied");
    state=(struct imortal_provider_supervision){0};flags_fault=1;
    assert(!imortal_provider_supervise(&state,250,entry,NULL,&mode));flags_fault=0;
    assert(state.child.pid>0&&state.retirement.kill_requested);finish(&state);assert(!state.cleanup_uncertain);assert(before==descriptors());puts("supervisor-post-clone-failure-owned-and-retired");
    assert(signal(SIGPIPE,SIG_DFL)!=SIG_ERR);state=(struct imortal_provider_supervision){0};
    assert(!imortal_provider_supervise(&state,250,entry,NULL,&mode)&&state.child.pid==-1);
    struct sigaction policy;assert(!sigaction(SIGPIPE,NULL,&policy)&&policy.sa_handler==SIG_DFL);
    assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);puts("supervisor-unsafe-sigpipe-denied-without-policy-change");
    assert(signal(SIGCHLD,SIG_IGN)!=SIG_ERR);state=(struct imortal_provider_supervision){0};
    assert(!imortal_provider_supervise(&state,250,entry,NULL,&mode)&&state.child.pid==-1);
    assert(signal(SIGCHLD,SIG_DFL)!=SIG_ERR);assert(before==descriptors());puts("supervisor-unreapable-child-policy-denied");
    for(unsigned i=0;i<2;i++){
        state=(struct imortal_provider_supervision){0};struct preparation prep={.state=&state,.result=i?2:0};
        assert(!pipe2(prep.report,O_CLOEXEC));
        assert(!imortal_provider_supervise(&state,250,never_released,deny_preparation,&prep));
        assert(prep.calls==1&&state.retirement.kill_requested);finish(&state);
        close(prep.report[1]);char byte;assert(read(prep.report[0],&byte,1)==0);close(prep.report[0]);
        assert(!state.cleanup_uncertain);assert(before==descriptors());printf("supervisor-parent-preparation-return-%d-retires-before-release\n",prep.result);
    }
    errno=0;assert(waitpid(-1,NULL,WNOHANG)==-1&&errno==ECHILD);
    return 0;
}
