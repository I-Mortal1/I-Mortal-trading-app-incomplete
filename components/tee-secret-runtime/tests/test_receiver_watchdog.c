#define _GNU_SOURCE
#include "../receiver_watchdog.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static unsigned descriptors(void){unsigned count=0;for(int fd=0;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)count++;return count;}
static double elapsed(struct timespec a,struct timespec b){return (double)(b.tv_sec-a.tv_sec)+(double)(b.tv_nsec-a.tv_nsec)/1e9;}
int main(void){
    setbuf(stdout,NULL);assert(geteuid()!=0);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    const char *labels[]={"clean-exit","guarded-stalled-callback","nonzero-exit","timeout-low","timeout-high","missing-cloexec","blocking-bootstrap","invalid-bootstrap","full-bootstrap","closed-bootstrap","unsafe-sigpipe","invalid-pidfd","null-output","nonchild-pidfd"};
    for(unsigned mode=0;mode<14;mode++){
        int barrier[2],status_pipe[2];assert(!pipe2(barrier,O_CLOEXEC));assert(!pipe2(status_pipe,O_CLOEXEC));assert(fcntl(barrier[1],F_SETFL,O_NONBLOCK)==0);pid_t owner=getpid(),child=fork();assert(child>=0);
        if(!child){
            close(barrier[1]);close(status_pipe[0]);if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=owner)_exit(3);
            if(mode==9){close(barrier[0]);assert(write(status_pipe[1],"x",1)==1);for(;;)pause();}
            unsigned char byte;assert(read(barrier[0],&byte,1)==1);
            if(mode==8){assert(write(status_pipe[1],"x",1)==1);for(;;)pause();}
            close(barrier[0]);close(status_pipe[1]);
            if(mode==1){assert(!imortal_runtime_guard_init());for(;;){struct timespec delay={1,0};nanosleep(&delay,NULL);}}
            _exit(mode==2?7:0);
        }
        close(barrier[0]);close(status_pipe[1]);int pidfd=(int)syscall(SYS_pidfd_open,child,0);assert(pidfd>=3);int supplied_pidfd=pidfd,supplied_bootstrap=barrier[1],extra=-1;
        if(mode==5)assert(!fcntl(pidfd,F_SETFD,0));
        if(mode==6)assert(!fcntl(barrier[1],F_SETFL,0));
        if(mode==7){extra=open("/dev/null",O_WRONLY|O_NONBLOCK|O_CLOEXEC);assert(extra>=3);supplied_bootstrap=extra;}
        if(mode==8){
            assert(write(barrier[1],"x",1)==1);char ready;assert(read(status_pipe[0],&ready,1)==1);
            unsigned char block[4096]={0};while(write(barrier[1],block,sizeof(block))>0){}
            while(write(barrier[1],block,1)>0){}assert(errno==EAGAIN);
        }
        if(mode==9){char ready;assert(read(status_pipe[0],&ready,1)==1);}
        if(mode==10)assert(signal(SIGPIPE,SIG_DFL)!=SIG_ERR);
        if(mode==11)supplied_pidfd=status_pipe[0];
        if(mode==13){extra=(int)syscall(SYS_pidfd_open,getpid(),0);assert(extra>=3);supplied_pidfd=extra;}
        struct timespec start,end;assert(!clock_gettime(CLOCK_MONOTONIC,&start));unsigned before=descriptors();struct imortal_provider_retirement retirement;
        int accepted=imortal_receiver_watchdog(supplied_pidfd,supplied_bootstrap,mode==3?249:mode==4?60001:250,mode==12?NULL:&retirement);
        assert(!clock_gettime(CLOCK_MONOTONIC,&end));assert(accepted==(mode==0));assert(before==descriptors());assert(elapsed(start,end)<3.0);
        if(mode==1){assert(elapsed(start,end)>=0.20);assert(retirement.kill_requested||retirement.reaped);}
        if(mode==13)assert(!retirement.kill_requested&&!retirement.reaped);
        if(mode==10)assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
        /* Test supervisor retains ownership when the primitive could not reap. */
        if(mode==12||!retirement.reaped){syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0);int status;assert(waitpid(child,&status,0)==child);if(mode==1)assert(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL);}
        if(extra>=0)close(extra);
        close(pidfd);close(barrier[1]);close(status_pipe[0]);printf("receiver-watchdog-%s-passed\n",labels[mode]);
    }
    return 0;
}
