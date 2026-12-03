#define _GNU_SOURCE
#include "receiver_supervisor.h"
#include "receiver_watchdog.h"
#include "receiver_exec.h"
#include <signal.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
int imortal_receiver_supervise(struct imortal_receiver_supervision *state,unsigned timeout_ms,
 const uint8_t executable[32],const uint8_t bootstrap[32],
 int (*child_prepare)(void *),int (*parent_prepare)(void *),void *context){
 if(!state||state->used)return 0;
 state->used=1;state->completed=0;
 state->child=(struct imortal_provider_child){.pid=-1,.pidfd=-1,.bootstrap=-1};
 state->retirement=(struct imortal_provider_retirement){0};
 uint8_t executable_pin[32],bootstrap_pin[32],zero[32]={0};
 if(!executable||!bootstrap||!child_prepare||!parent_prepare||timeout_ms<250||timeout_ms>60000)return 0;
 memcpy(executable_pin,executable,32);memcpy(bootstrap_pin,bootstrap,32);
 if(!memcmp(executable_pin,zero,32)||!memcmp(bootstrap_pin,zero,32))return 0;
 sigset_t blocked;struct sigaction action;
 if(sigprocmask(SIG_BLOCK,NULL,&blocked)||sigaction(SIGPIPE,NULL,&action)||
    (sigismember(&blocked,SIGPIPE)!=1&&action.sa_handler!=SIG_IGN))return 0;
 int spawned=imortal_provider_spawn(&state->child);
 if(!spawned){
  if(child_prepare(context)==1)imortal_receiver_exec(executable_pin,bootstrap_pin);
  _exit(125);
 }
 if(spawned==1&&parent_prepare(context)==1)
  state->completed=imortal_receiver_watchdog(state->child.pidfd,state->child.bootstrap,timeout_ms,&state->retirement)==1;
 if(state->child.pid>0&&!state->retirement.reaped&&state->child.pidfd>=3){
  if(!syscall(SYS_pidfd_send_signal,state->child.pidfd,SIGKILL,NULL,0))state->retirement.kill_requested=1;
  siginfo_t status={0};
  if(!waitid(P_PIDFD,(id_t)state->child.pidfd,&status,WEXITED|WNOHANG)&&status.si_pid)state->retirement.reaped=1;
 }
 if(state->retirement.reaped){
  close(state->child.pidfd);close(state->child.bootstrap);
  state->child.pidfd=-1;state->child.bootstrap=-1;
 }
 return state->completed==1;
}
