/* I_Mortal operator-only synthetic native diagnostic; NOT a worker/tool/launcher.
 * Never compile/run without the explicitly approved diagnostic build exception.
 * Fixed cases only; no argv, environment, keys, provider or external networking.
 * fork here is diagnostic orchestration, NOT the production PIDFD supervisor.
 */
#define _GNU_SOURCE
#include "supervisor_pipe_candidate.h"
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>

static int ready(int fd,short events) {
    struct pollfd p={.fd=fd,.events=events};
    return poll(&p,1,1000)==1 && (p.revents&events);
}

static int child_case(unsigned scenario,struct imortal_supervisor_pipe_candidate *state) {
    if(!imortal_supervisor_pipe_prepare_child(state))return 10;
    if(scenario==0) {
        char request=0;
        if(!ready(0,POLLIN) || read(0,&request,1)!=1 || request!='Q'
            || !ready(1,POLLOUT) || write(1,"P",1)!=1)return 11;
        return 0;
    }
    if(scenario==6)return imortal_supervisor_pipe_prepare_child(state)==0?0:12;
    if(scenario==9)return imortal_supervisor_pipe_create(state)==0?0:13;
    int extra=-1;
    if(scenario==1){extra=dup(0);if(extra<3)return 14;}
    if(scenario==2 && dup2(1,0)!=0)return 15;
    if(scenario==3)state->expected[0].inode++;
    if(scenario==4) {
        if(dup2(1,2)!=2)return 16;
        state->expected[2]=state->expected[1];
    }
    if(scenario==5) {
        int nullfd=open("/dev/null",O_RDONLY|O_CLOEXEC);
        if(nullfd<3 || dup2(nullfd,0)!=0)return 17;
        if(close(nullfd))return 18;
    }
    if(scenario==7) {
        /* Local synthetic socket only. No connect, DNS, metadata or packets. */
        int pair[2];
        if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair))return 19;
        if(dup2(pair[0],0)!=0)return 20;
        int a=close(pair[0]),b=close(pair[1]);
        if(a||b)return 21;
    }
    if(scenario==8 && close(0))return 22;
    /* Each stdio role must remain nonblocking. A stalled peer must not turn
     * a future bounded channel operation into an unbounded read or write. */
    if(scenario>=10 && scenario<=12) {
        int fd=(int)scenario-10,flags=fcntl(fd,F_GETFL);
        if(flags<0 || fcntl(fd,F_SETFL,flags&~O_NONBLOCK))return 24;
    }
    int accepted=imortal_pipe_inventory_candidate(state->expected);
    if(extra>=0)close(extra);
    return accepted?23:0;
}

static int reap_bounded(pid_t child,int *status) {
    for(unsigned i=0;i<250;i++) {
        pid_t result=waitpid(child,status,WNOHANG);
        if(result==child)return 1;
        if(result<0 && errno!=EINTR)return 0;
        poll(NULL,0,10);
    }
    kill(child,SIGKILL);
    while(waitpid(child,status,0)<0){if(errno!=EINTR)return 0;}
    return 0;
}

int main(void) {
    if(getuid()==0)return 90;
    struct sigaction ignore={.sa_handler=SIG_IGN};
    if(sigemptyset(&ignore.sa_mask) || sigaction(SIGPIPE,&ignore,NULL))return 91;
    unsigned passed=0;
    for(unsigned scenario=0;scenario<13;scenario++) {
        struct imortal_supervisor_pipe_candidate state={0};
        if(!imortal_supervisor_pipe_create(&state))return 92;
        pid_t parent=getpid(),child=fork();
        if(child<0){imortal_supervisor_pipe_close(&state);return 93;}
        if(!child) {
            if(prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent)_exit(94);
            alarm(2);
            _exit(child_case(scenario,&state));
        }
        int valid=imortal_supervisor_pipe_prepare_parent(&state);
        if(valid && scenario==0) {
            char response=0;
            valid=ready(state.parent[0],POLLOUT) && write(state.parent[0],"Q",1)==1
                && ready(state.parent[1],POLLIN) && read(state.parent[1],&response,1)==1 && response=='P';
        }
        if(!valid)kill(child,SIGKILL);
        int status=0,reaped=reap_bounded(child,&status);
        imortal_supervisor_pipe_close(&state);
        if(!valid || !reaped || !WIFEXITED(status) || WEXITSTATUS(status)!=0) {
            printf("I_Mortal synthetic pipe case %u failed\n",scenario);
            return 95;
        }
        passed++;
    }
    printf("I_Mortal synthetic pipe cases passed: %u; production_ready=false\n",passed);
    return passed==13?0:96;
}
