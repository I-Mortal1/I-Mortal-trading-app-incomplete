#define _GNU_SOURCE
#include "provider_group.h"
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int pipe_policy(void){sigset_t blocked;struct sigaction action;return !sigprocmask(SIG_BLOCK,NULL,&blocked)&&!sigaction(SIGPIPE,NULL,&action)&&(sigismember(&blocked,SIGPIPE)==1||action.sa_handler==SIG_IGN);}
static int before(const struct timespec *deadline){struct timespec now;return !clock_gettime(CLOCK_MONOTONIC,&now)&&(now.tv_sec<deadline->tv_sec||(now.tv_sec==deadline->tv_sec&&now.tv_nsec<deadline->tv_nsec));}
static int watch(struct imortal_provider_child children[3],unsigned timeout,struct imortal_provider_retirement retired[3]){
    if(!pipe_policy())return 0;
    struct stat pipes[3];
    for(unsigned i=0;i<3;i++){
        int pidfd=children[i].pidfd,bootstrap=children[i].bootstrap;siginfo_t status={0};
        int flags=fcntl(pidfd,F_GETFD),writer=fcntl(bootstrap,F_GETFD),mode=fcntl(bootstrap,F_GETFL);
        if(children[i].pid<=0||pidfd<3||bootstrap<3||pidfd==bootstrap||flags<0||!(flags&FD_CLOEXEC)||writer<0||!(writer&FD_CLOEXEC)||mode<0||!(mode&O_NONBLOCK)||(mode&O_ACCMODE)!=O_WRONLY||fstat(bootstrap,&pipes[i])||!S_ISFIFO(pipes[i].st_mode)||pipes[i].st_uid!=geteuid()||waitid(P_PIDFD,(id_t)pidfd,&status,WEXITED|WNOHANG|WNOWAIT)||status.si_pid)return 0;
        for(unsigned j=0;j<i;j++)if(children[j].pid==children[i].pid||children[j].pidfd==pidfd||children[j].bootstrap==bootstrap||(pipes[j].st_dev==pipes[i].st_dev&&pipes[j].st_ino==pipes[i].st_ino))return 0;
    }
    int timer=timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC|TFD_NONBLOCK),result=0;
    if(timer<0)return 0;
    struct itimerspec limit={0};
    if(clock_gettime(CLOCK_MONOTONIC,&limit.it_value))goto done;
    limit.it_value.tv_sec+=timeout/1000;limit.it_value.tv_nsec+=(long)(timeout%1000)*1000000;
    if(limit.it_value.tv_nsec>=1000000000){limit.it_value.tv_sec++;limit.it_value.tv_nsec-=1000000000;}
    if(timerfd_settime(timer,TFD_TIMER_ABSTIME,&limit,NULL)||!before(&limit.it_value))goto done;
    for(unsigned i=0;i<3;i++){const unsigned char release=1;if(!before(&limit.it_value)||write(children[i].bootstrap,&release,1)!=1)goto done;}
    struct pollfd events[4]={{.fd=timer,.events=POLLIN}};
    for(unsigned i=0;i<3;i++)events[i+1]=(struct pollfd){.fd=children[i].pidfd,.events=POLLIN};
    unsigned completed=0;
    while(completed<3){
        if(!before(&limit.it_value)||poll(events,4,-1)<=0||events[0].revents||!before(&limit.it_value))goto done;
        for(unsigned i=0;i<3;i++){
            if(retired[i].reaped)continue;
            short ready=events[i+1].revents;
            if(ready&(POLLERR|POLLHUP|POLLNVAL))goto done;
            if(ready&POLLIN){
                siginfo_t status={0};
                if(waitid(P_PIDFD,(id_t)children[i].pidfd,&status,WEXITED|WNOHANG)||!status.si_pid)goto done;
                retired[i].reaped=1;completed++;events[i+1].fd=-1;
                if(status.si_code!=CLD_EXITED||status.si_status!=0||!before(&limit.it_value))goto done;
            }
        }
    }
    result=1;
done:close(timer);return result;
}
int imortal_provider_group_supervise(struct imortal_provider_group *state,unsigned timeout,int (*const input[3])(void *),int (*prepare)(unsigned,const struct imortal_provider_child [3],void *),void *context){
    if(!state||state->used)return 0;
    state->used=1;state->completed=0;
    struct imortal_provider_child children[3];struct imortal_provider_retirement retired[3]={{0}};
    for(unsigned i=0;i<3;i++)children[i]=(struct imortal_provider_child){.pid=-1,.pidfd=-1,.bootstrap=-1};
    if(!input||!input[0]||!input[1]||!input[2]||!prepare||timeout<250||timeout>15000||!pipe_policy())goto cleanup;
    int (*const entries[3])(void *)={input[0],input[1],input[2]};
    for(unsigned i=0;i<3;i++){
        int spawned=imortal_provider_spawn(&children[i]);
        if(!spawned){
            for(unsigned j=0;j<i;j++){if(children[j].pidfd>=3)close(children[j].pidfd);if(children[j].bootstrap>=3)close(children[j].bootstrap);}
            _exit(entries[i](context)==1?0:125);
        }
        if(spawned!=1)goto cleanup;
        if(i==1&&prepare(IMORTAL_PROVIDER_PEERS_KNOWN,children,context)!=1)goto cleanup;
    }
    if(prepare(IMORTAL_PROVIDER_ALL_CHILDREN_KNOWN,children,context)!=1)goto cleanup;
    state->completed=watch(children,timeout,retired);
cleanup:
    for(unsigned i=0;i<3;i++){
        if(children[i].pid>0&&!retired[i].reaped&&children[i].pidfd>=3){
            if(!syscall(SYS_pidfd_send_signal,children[i].pidfd,SIGKILL,NULL,0))retired[i].kill_requested=1;
            siginfo_t status={0};if(!waitid(P_PIDFD,(id_t)children[i].pidfd,&status,WEXITED|WNOHANG)&&status.si_pid)retired[i].reaped=1;
        }
        if(retired[i].reaped){close(children[i].pidfd);close(children[i].bootstrap);children[i].pidfd=-1;children[i].bootstrap=-1;}
    }
    memcpy(state->children,children,sizeof(children));memcpy(state->retirement,retired,sizeof(retired));
    return state->completed==1;
}
