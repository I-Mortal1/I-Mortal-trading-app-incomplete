#define _GNU_SOURCE
/* Synthetic guardian PORTS only; actual clone3/pidfd children are used.
 * No writable cgroup/kernel-guardian acceptance is claimed by this fixture. */
#include "receiver_role_group.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static unsigned mode;
struct context {struct imortal_receiver_role_group state;struct imortal_receiver_group_guardian guardian;int fds[2];unsigned current_calls,empty_calls,stops;int (*entries[3])(void *);_Atomic int *entered,*evil;};
static int evil(void *p){struct context *c=p;atomic_store(c->evil,1);return 1;}
static int entry(struct context *c,unsigned role){
 assert(fcntl(c->fds[0],F_GETFD)==-1&&errno==EBADF);assert(fcntl(c->fds[1],F_GETFD)==-1&&errno==EBADF);
 atomic_fetch_add(&c->entered[role],1);
 unsigned selected=mode<=2?mode:mode==4?1:mode==5?2:0;
 if(mode!=6&&role==selected){usleep(20000);if(mode==5)raise(SIGTERM);return mode==3?0:mode==4?-1:1;}
 for(;;)usleep(10000);
}
static int node(void *p){return entry(p,0);}
static int principal(void *p){return entry(p,1);}
static int control(void *p){return entry(p,2);}
static int current(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->current_calls++;return mode!=22&&!(mode==27&&c->current_calls>2);}
static int contains(const uint8_t binding[32],const struct imortal_provider_child children[3],void *p){(void)p;assert(binding[0]==7);for(unsigned i=0;i<3;i++)assert(children[i].pid>0&&children[i].pidfd>=3);return mode!=26;}
static int stop(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->stops++;assert(c->stops==1);if(mode==31)assert(!imortal_receiver_role_group_observe(&c->state));return mode!=28;}
static int empty(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->empty_calls++;return mode!=23&&!(mode==29&&c->stops);}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *p){
 struct context *c=p;(void)children;
 if(mode==24&&phase==1)return 0;
 if(mode==25&&phase==2)return 0;
 if(mode==32)assert(!imortal_receiver_role_group_run(&c->state,250,c->entries,prepare,c,&c->guardian));
 if(mode==33&&phase==1)c->entries[2]=evil;
 if(mode==34&&phase==1)c->guardian.stop=NULL;
 if(mode==35&&phase==1)close(c->fds[0]);
 return 1;
}
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(mode<36);struct context c={0};assert(!pipe2(c.fds,O_CLOEXEC));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 c.entered=mmap(NULL,4*sizeof(*c.entered),PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_SHARED,-1,0);assert(c.entered!=MAP_FAILED);c.evil=c.entered+3;
 for(unsigned i=0;i<4;i++)atomic_init(&c.entered[i],0);
 c.entries[0]=node;c.entries[1]=principal;c.entries[2]=control;c.guardian=(struct imortal_receiver_group_guardian){.fd_count=2,.supervisor_only_fds={c.fds[0],c.fds[1]},.current=current,.contains=contains,.stop=stop,.empty=empty,.context=&c};memset(c.guardian.binding,7,32);
 if(mode==12)c.guardian.current=NULL;
 if(mode==13)c.guardian.contains=NULL;
 if(mode==14)c.guardian.stop=NULL;
 if(mode==15)c.guardian.empty=NULL;
 if(mode==16)memset(c.guardian.binding,0,32);
 if(mode==17)c.guardian.fd_count=0;
 if(mode==18)c.guardian.fd_count=5;
 if(mode==19)c.guardian.supervisor_only_fds[1]=c.fds[0];
 if(mode==20)assert(!fcntl(c.fds[0],F_SETFD,0));
 if(mode==21)close(c.fds[0]);
 struct timespec start,end;assert(!clock_gettime(CLOCK_MONOTONIC,&start));
 int result=imortal_receiver_role_group_run(&c.state,mode==7?249:mode==8?15001:250,
  mode==9?NULL:c.entries,mode==10?NULL:prepare,&c,mode==11?NULL:&c.guardian);
 for(unsigned i=0;i<150&&!result&&c.state.owns_group;i++){usleep(1000);result=imortal_receiver_role_group_observe(&c.state);}
 assert(!clock_gettime(CLOCK_MONOTONIC,&end));
 unsigned before_ownership=mode>=7&&mode<=23;
 if(before_ownership){assert(!result&&!c.state.owns_group&&!c.stops);for(unsigned i=0;i<3;i++)assert(!atomic_load(&c.entered[i]));}
 else{
  assert(c.state.owns_group&&c.state.stop_requested&&c.stops==(mode==35?0u:1u));
  assert(result==!(mode==27||mode==28||mode==29||mode==35));
  assert(!c.state.children.completed);
  for(unsigned i=0;i<3;i++)if(c.state.children.children[i].pid>0){assert(c.state.children.retirement[i].reaped);assert(c.state.children.children[i].pidfd==-1&&c.state.children.children[i].bootstrap==-1);}
 }
 assert(!atomic_load(c.evil));assert(c.state.used&&!c.state.busy);
 if(mode<6)assert(end.tv_sec-start.tv_sec<2);
 if(mode==30){pid_t child=fork();assert(child>=0);if(!child)_exit(imortal_receiver_role_group_observe(&c.state)?1:0);int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
 unsigned stops=c.stops;assert(!imortal_receiver_role_group_run(&c.state,250,c.entries,prepare,&c,&c.guardian));assert(c.stops==stops);
 for(unsigned i=0;i<2;i++)if(fcntl(c.fds[i],F_GETFD)>=0)close(c.fds[i]);
 assert(!munmap(c.entered,4*sizeof(*c.entered)));return 0;
}
