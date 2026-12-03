#define _GNU_SOURCE
/* I_Mortal real child staging/readiness/barrier fixtures; no root or signing. */
#include "provider_staged_spawn.h"
#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static _Atomic unsigned worker_ready,worker_stop;
static void *worker(void *p){(void)p;atomic_store(&worker_ready,1);while(!atomic_load(&worker_stop))usleep(1000);return NULL;}
static unsigned mode;static _Atomic unsigned *steps;
static int stage(unsigned role,void *p){assert(p==steps&&role>=1&&role<=3);atomic_fetch_add(steps,1);if(mode==20)assert(!prctl(PR_SET_PDEATHSIG,0));return mode==3?0:mode==4?-1:mode==5?2:1;}
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(mode<21);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 steps=mmap(NULL,2*sizeof(*steps),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(steps!=MAP_FAILED);atomic_init(steps,0);atomic_init(steps+1,0);
 struct imortal_provider_staged_child state={0};uint8_t scope[32]={7};if(mode==6)scope[0]=0;
 pthread_t thread={0};if(mode==18){assert(!pthread_create(&thread,NULL,worker,NULL));while(!atomic_load(&worker_ready))usleep(1000);}
 int result=imortal_provider_staged_spawn(mode==9?NULL:&state,mode==7?4:mode<3?mode+1:1,scope,mode==8?NULL:stage,steps);
 if(result==0){atomic_fetch_add(steps+1,1);_exit(0);}
 if((mode>=6&&mode<=9)||mode==18){assert(result==-1&&state.child.pid<=0&&!atomic_load(steps));if(mode==18){atomic_store(&worker_stop,1);assert(!pthread_join(thread,NULL));}assert(!munmap(steps,2*sizeof(*steps)));return 0;}
 assert(result==1&&state.child.pid>0);pid_t actual=state.child.pid;
 struct pollfd events[2]={{state.readiness,POLLIN,0},{state.child.pidfd,POLLIN,0}};assert(poll(events,2,2000)>0);assert(atomic_load(steps)==1&&!atomic_load(steps+1));
 if(mode==19){pid_t other=fork();assert(other>=0);if(!other)_exit(imortal_provider_staged_ready(&state)?1:0);int check;assert(waitpid(other,&check,0)==other&&WIFEXITED(check)&&WEXITSTATUS(check)==0);}
 if(mode==12)state.scope[0]^=1;
 if(mode==13)state.child.pid++;
 if(mode==15){close(state.readiness);state.readiness=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(state.readiness>=3);}
 if(mode==16){close(state.child.bootstrap);state.child.bootstrap=open("/dev/null",O_WRONLY|O_CLOEXEC);assert(state.child.bootstrap>=3);}
 if(mode==17)state.owner++;
 unsigned failed=(mode>=3&&mode<=5)||mode==20;int ready=imortal_provider_staged_ready(&state);assert(ready==!(failed||(mode>=12&&mode!=14&&mode!=19)));assert(!imortal_provider_staged_ready(&state));
 if(!failed&&mode!=10&&(mode<15||mode==19)){unsigned char release=mode==11?2:1;if(mode==12||mode==13)assert(!syscall(SYS_pidfd_send_signal,state.child.pidfd,SIGKILL,NULL,0));else assert(write(state.child.bootstrap,&release,1)==1);}
 else if(mode==10){close(state.child.bootstrap);state.child.bootstrap=-1;}
 else if(!failed)assert(!syscall(SYS_pidfd_send_signal,state.child.pidfd,SIGKILL,NULL,0));
 int status;assert(waitpid(actual,&status,0)==actual);unsigned success=mode<3||mode==14||mode==19;assert(atomic_load(steps+1)==success);
 if(success)assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);else if(failed||mode==10||mode==11)assert(WIFEXITED(status)&&WEXITSTATUS(status)==126);else if(mode==16)assert((WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL)||(WIFEXITED(status)&&WEXITSTATUS(status)==126));else assert(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL);
 assert(imortal_provider_staged_spawn(&state,1,scope,stage,steps)==-1);close(state.child.pidfd);if(state.child.bootstrap>=3)close(state.child.bootstrap);close(state.readiness);assert(!munmap(steps,2*sizeof(*steps)));return 0;
}
