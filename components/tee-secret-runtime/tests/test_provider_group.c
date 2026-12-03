#define _GNU_SOURCE
#include "../provider_group.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int failed_write=-1,failed_timer,failed_flags,failed_reap;
ssize_t __real_write(int,const void *,size_t);
ssize_t __wrap_write(int fd,const void *data,size_t length){if(fd==failed_write){errno=EPIPE;return -1;}return __real_write(fd,data,length);}
int __real_timerfd_settime(int,int,const struct itimerspec *,struct itimerspec *);
int __wrap_timerfd_settime(int fd,int flags,const struct itimerspec *value,struct itimerspec *old){if(failed_timer){errno=EIO;return -1;}return __real_timerfd_settime(fd,flags,value,old);}
int __real_waitid(idtype_t,id_t,siginfo_t *,int);
int __wrap_waitid(idtype_t kind,id_t id,siginfo_t *status,int flags){if(failed_reap&&!(flags&WNOWAIT)){errno=EAGAIN;return -1;}return __real_waitid(kind,id,status,flags);}
int __real_fcntl(int,int,...);
int __wrap_fcntl(int fd,int command,...){
    if(command==F_GETFD){if(failed_flags&&fd>=3&&syscall(SYS_pidfd_send_signal,fd,0,NULL,0)==0){errno=EBADF;return -1;}return __real_fcntl(fd,command);}
    if(command==F_GETFL)return __real_fcntl(fd,command);
    assert(command==F_SETFL||command==F_SETFD);va_list values;va_start(values,command);int value=va_arg(values,int);va_end(values);return __real_fcntl(fd,command,value);
}
struct fixture {unsigned mode,phases,seed;int report[3][2];};
static int run(void *context,unsigned role){
    struct fixture *f=context;assert(f->seed==(role==2?7:0));
    for(unsigned i=0;i<3;i++){close(f->report[i][0]);if(i!=role)close(f->report[i][1]);}
    int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
    int declared=f->report[role][1];assert(!imortal_runtime_guard_null_standard_streams());assert(!imortal_runtime_guard_inherited_descriptors(&declared,1));assert(!imortal_runtime_guard_init());
    assert(write(declared,"x",1)==1);
    if(f->mode==4&&role==1)raise(SIGKILL);
    if((f->mode==5&&role==0)||(f->mode==6&&role==2))for(;;){struct timespec delay={1,0};nanosleep(&delay,NULL);}
    if((f->mode==1&&role==0)||(f->mode==3&&role==2))return 0;
    return f->mode==2&&role==1?2:1;
}
static int registry(void *context){return run(context,0);}
static int release(void *context){return run(context,1);}
static int admission(void *context){return run(context,2);}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *context){
    struct fixture *f=context;f->phases++;assert(phase==f->phases);
    assert(children[0].pid>0&&children[1].pid>0&&children[0].pid!=children[1].pid);
    if(phase==1){assert(children[2].pid==-1);f->seed=7;if(f->mode==7)return 0;}
    else{
        assert(children[2].pid>0&&children[2].pid!=children[0].pid&&children[2].pid!=children[1].pid);
        if(f->mode==8)return 2;
        if(f->mode==14)assert(!close(children[0].bootstrap));
        if(f->mode==15)failed_write=children[1].bootstrap;
    }
    for(unsigned i=0;i<(phase==1?2:3);i++){siginfo_t status={0};assert(!waitid(P_PIDFD,(id_t)children[i].pidfd,&status,WEXITED|WNOHANG|WNOWAIT)&&!status.si_pid);}
    return 1;
}
static void finish(struct imortal_provider_group *state){
    for(unsigned i=0;i<3;i++){
        if(state->children[i].pid<=0)continue;
        if(state->retirement[i].reaped){assert(state->children[i].pidfd==-1&&state->children[i].bootstrap==-1);continue;}
        struct pollfd event={.fd=state->children[i].pidfd,.events=POLLIN};assert(poll(&event,1,3000)==1&&(event.revents&POLLIN));
        int status;assert(waitpid(state->children[i].pid,&status,0)==state->children[i].pid);close(state->children[i].pidfd);close(state->children[i].bootstrap);
    }
}
static unsigned descriptors(void){unsigned n=0;for(int fd=0;fd<256;fd++)if(__real_fcntl(fd,F_GETFD)>=0)n++;return n;}
int main(void){
    for(int fd=3;fd<256;fd++)close(fd);
    setbuf(stdout,NULL);assert(geteuid()!=0);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    struct rlimit core={0,0},files={256,256};assert(!setrlimit(RLIMIT_CORE,&core)&&!setrlimit(RLIMIT_NOFILE,&files));unsigned baseline=descriptors();
    const char *labels[]={"valid","registry-denied","release-non-one","admission-denied","signal-death","registry-stall","admission-stall","first-preparation-denied","second-preparation-non-one","missing-entry","missing-preparation","short-timeout","long-timeout","unsafe-sigpipe","closed-bootstrap","partial-release-failure","timer-arm-failure","pending-reap-ownership","post-clone-failure","ordered-bootstrap-metadata","blocked-sigpipe"};
    for(unsigned mode=0;mode<21;mode++){
        struct fixture f={.mode=mode};for(unsigned i=0;i<3;i++)assert(!pipe2(f.report[i],O_CLOEXEC));
        int (*entries[3])(void *)={registry,release,admission};if(mode==9)entries[1]=NULL;
        if(mode==13||mode==20)assert(signal(SIGPIPE,SIG_DFL)!=SIG_ERR);
        sigset_t blocked,previous;sigemptyset(&blocked);sigaddset(&blocked,SIGPIPE);if(mode==20)assert(!sigprocmask(SIG_BLOCK,&blocked,&previous));
        failed_timer=mode==16;failed_reap=mode==17;failed_flags=mode==18;failed_write=-1;
        struct imortal_provider_group group={0};int expected=mode==0||mode==19||mode==20;
        assert(imortal_provider_group_supervise(&group,mode==11?249:mode==12?15001:250,entries,mode==10?NULL:prepare,&f)==expected);
        failed_timer=failed_reap=failed_flags=0;failed_write=-1;
        if(mode==20)assert(!sigprocmask(SIG_SETMASK,&previous,NULL));
        assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
        struct imortal_provider_child saved[3];memcpy(saved,group.children,sizeof(saved));
        assert(!imortal_provider_group_supervise(&group,250,entries,prepare,&f)&&!memcmp(saved,group.children,sizeof(saved)));
        finish(&group);
        for(unsigned i=0;i<3;i++){
            close(f.report[i][1]);char bytes[2];ssize_t count=read(f.report[i][0],bytes,sizeof(bytes));assert(count>=0&&count<=1);close(f.report[i][0]);
            if(expected)assert(count==1);
            if(mode==7||mode==8||mode==9||mode==10||mode==11||mode==12||mode==13||mode==14||mode==16||mode==18||(mode==15&&i>0))assert(count==0);
        }
        assert(group.used&&group.completed==(unsigned)expected&&baseline==descriptors());printf("provider-group-%s-passed\n",labels[mode]);
    }
    assert(!imortal_provider_group_supervise(NULL,250,NULL,NULL,NULL));puts("provider-group-null-state-denied");return 0;
}
