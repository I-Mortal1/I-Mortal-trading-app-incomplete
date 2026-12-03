#define _GNU_SOURCE
#include "provider_supervisor.h"
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
int imortal_provider_supervise(struct imortal_provider_supervision *state,unsigned timeout_ms,int (*entry)(void *),int (*parent_prepare)(void *),void *context){
    if(!state||state->used)return 0;
    state->used=1;state->completed=0;state->cleanup_uncertain=0;
    state->child=(struct imortal_provider_child){.pid=-1,.pidfd=-1,.bootstrap=-1};
    state->retirement=(struct imortal_provider_retirement){0};
    sigset_t blocked;struct sigaction action;
    if(!entry||timeout_ms<250||timeout_ms>15000||sigprocmask(SIG_BLOCK,NULL,&blocked)||sigaction(SIGPIPE,NULL,&action)||
       (sigismember(&blocked,SIGPIPE)!=1&&action.sa_handler!=SIG_IGN))return 0;
    int spawned=imortal_provider_spawn(&state->child);
    if(!spawned)_exit(entry(context)==1?0:125);
    if(spawned==1&&(!parent_prepare||parent_prepare(context)==1))state->completed=imortal_provider_watchdog(state->child.pidfd,state->child.bootstrap,timeout_ms,&state->retirement)==1;
    /* Spawn may fail AFTER clone. Never discard that still-owned child. */
    if(state->child.pid>0&&!state->retirement.reaped&&state->child.pidfd>=3){
        if(!syscall(SYS_pidfd_send_signal,state->child.pidfd,SIGKILL,NULL,0))state->retirement.kill_requested=1;
        siginfo_t status={0};
        if(!waitid(P_PIDFD,(id_t)state->child.pidfd,&status,WEXITED|WNOHANG)&&status.si_pid)state->retirement.reaped=1;
    }
    if(state->retirement.reaped){
        /* Never retry a numeric descriptor after a failed close. Preserve the
         * uncertainty explicitly; reaped does not prove channel closure. */
        int pidfd_closed=close(state->child.pidfd);
        int bootstrap_closed=close(state->child.bootstrap);
        if(pidfd_closed||bootstrap_closed){state->cleanup_uncertain=1;state->completed=0;}
        state->child.pidfd=-1;state->child.bootstrap=-1;
    }
    return state->completed==1;
}
