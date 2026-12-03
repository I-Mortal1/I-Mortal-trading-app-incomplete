#define _GNU_SOURCE
#include "receiver_watchdog.h"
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
static int before(const struct timespec *deadline){struct timespec now;return !clock_gettime(CLOCK_MONOTONIC,&now)&&(now.tv_sec<deadline->tv_sec||(now.tv_sec==deadline->tv_sec&&now.tv_nsec<deadline->tv_nsec));}
int imortal_receiver_watchdog(int pidfd,int bootstrap,unsigned timeout_ms,struct imortal_provider_retirement *retirement){
    if(!retirement)return 0;
    memset(retirement,0,sizeof(*retirement));
    if(geteuid()==0||pidfd<3||bootstrap<3||pidfd==bootstrap||timeout_ms<250||timeout_ms>60000)return 0;
    int flags=fcntl(pidfd,F_GETFD);siginfo_t status={0};
    if(flags<0||!(flags&FD_CLOEXEC)||waitid(P_PIDFD,(id_t)pidfd,&status,WEXITED|WNOHANG|WNOWAIT))return 0;
    int timer=-1,result=0;
    if(status.si_pid)goto cleanup;
    sigset_t blocked;struct sigaction pipe_action;
    if(sigprocmask(SIG_BLOCK,NULL,&blocked)||sigaction(SIGPIPE,NULL,&pipe_action)||
       (sigismember(&blocked,SIGPIPE)!=1&&pipe_action.sa_handler!=SIG_IGN))goto cleanup;
    struct stat pipe_info;flags=fcntl(bootstrap,F_GETFL);int descriptor_flags=fcntl(bootstrap,F_GETFD);
    if(flags<0||descriptor_flags<0||!(descriptor_flags&FD_CLOEXEC)||!(flags&O_NONBLOCK)||(flags&O_ACCMODE)!=O_WRONLY||fstat(bootstrap,&pipe_info)||!S_ISFIFO(pipe_info.st_mode)||pipe_info.st_uid!=geteuid())goto cleanup;
    struct itimerspec limit={0};
    if(clock_gettime(CLOCK_MONOTONIC,&limit.it_value))goto cleanup;
    limit.it_value.tv_sec+=timeout_ms/1000;limit.it_value.tv_nsec+=(long)(timeout_ms%1000)*1000000;
    if(limit.it_value.tv_nsec>=1000000000){limit.it_value.tv_sec++;limit.it_value.tv_nsec-=1000000000;}
    timer=timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC|TFD_NONBLOCK);
    if(timer<0||timerfd_settime(timer,TFD_TIMER_ABSTIME,&limit,NULL)||!before(&limit.it_value))goto cleanup;
    /* A blocked/ignored SIGPIPE policy was checked before this public write. */
    const unsigned char release=1;if(write(bootstrap,&release,1)!=1)goto cleanup;
    struct pollfd events[2]={{.fd=timer,.events=POLLIN},{.fd=pidfd,.events=POLLIN}};
    if(!before(&limit.it_value)||poll(events,2,-1)<=0||events[0].revents||!(events[1].revents&POLLIN)||events[1].revents&(POLLERR|POLLHUP|POLLNVAL)||!before(&limit.it_value))goto cleanup;
    memset(&status,0,sizeof(status));
    if(waitid(P_PIDFD,(id_t)pidfd,&status,WEXITED|WNOHANG)||!status.si_pid)goto cleanup;
    retirement->reaped=1;result=status.si_code==CLD_EXITED&&status.si_status==0&&before(&limit.it_value);
cleanup:
    if(!result&&!retirement->reaped){
        if(syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0)==0)retirement->kill_requested=1;
        memset(&status,0,sizeof(status));if(!waitid(P_PIDFD,(id_t)pidfd,&status,WEXITED|WNOHANG)&&status.si_pid)retirement->reaped=1;
    }
    if(timer>=0)close(timer);
    return result;
}
