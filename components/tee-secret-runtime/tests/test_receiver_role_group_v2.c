#define _GNU_SOURCE
/* Synthetic guardian PORTS only; actual clone3/pidfd children are used.
 * No writable cgroup/kernel-guardian acceptance is claimed by this fixture. */
#include "receiver_role_group_v2.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/prctl.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static unsigned mode;
static _Atomic int worker_ready,worker_stop;
static void *worker(void *p){(void)p;atomic_store(&worker_ready,1);while(!atomic_load(&worker_stop))usleep(1000);return NULL;}
struct context {struct imortal_receiver_role_group_v2 state;struct imortal_control_authority_channel authority;int authority_peer;struct imortal_receiver_group_guardian guardian;int fds[2];unsigned current_calls,empty_calls,stops;int (*entries[3])(void *);_Atomic int *entered,*evil;};
static int evil(void *p){struct context *c=p;atomic_store(c->evil,1);return 1;}
static int entry(struct context *c,unsigned role){
 assert(fcntl(c->authority_peer,F_GETFD)==-1&&errno==EBADF);if(role<2)assert(fcntl(10,F_GETFD)==-1&&errno==EBADF);else{assert(fcntl(10,F_GETFD)==0);if(mode==56){char bytes[6];assert(recv(10,bytes,6,MSG_PEEK|MSG_DONTWAIT)==6&&!memcmp(bytes,"PUBLIC",6));}}
 assert(fcntl(c->fds[0],F_GETFD)==-1&&errno==EBADF);assert(fcntl(c->fds[1],F_GETFD)==-1&&errno==EBADF);
 atomic_fetch_add(&c->entered[role],1);
 unsigned selected=mode==56?2:mode<=2?mode:mode==4?1:mode==5?2:0;
 if(mode!=6&&role==selected){for(unsigned i=0;i<100&&(atomic_load(c->entered)+atomic_load(c->entered+1)+atomic_load(c->entered+2))<3;i++)usleep(1000);assert(atomic_load(c->entered)==1&&atomic_load(c->entered+1)==1&&atomic_load(c->entered+2)==1);usleep(20000);if(mode==5)raise(SIGTERM);return mode==3?0:mode==4?-1:1;}
 for(;;)usleep(10000);
}
static int node(void *p){return entry(p,0);}
static int principal(void *p){return entry(p,1);}
static int control(void *p){return entry(p,2);}
static int current(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->current_calls++;return mode!=22&&!(mode==27&&c->current_calls>2);}
static int contains(const uint8_t binding[32],const struct imortal_provider_child children[3],void *p){(void)p;assert(binding[0]==7);for(unsigned i=0;i<3;i++)assert(children[i].pid>0&&children[i].pidfd>=3);return mode!=26;}
static int stop(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->stops++;assert(c->stops==1);if(mode==31)assert(!imortal_receiver_role_group_v2_observe(&c->state));return mode!=28;}
static int empty(const uint8_t binding[32],void *p){struct context *c=p;assert(binding[0]==7);c->empty_calls++;return mode!=23&&!(mode==29&&c->stops);}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *p){
 struct context *c=p;(void)children;
 if(mode==61&&phase==1)assert(dup3(c->fds[0],64,O_CLOEXEC)==64);
 if(mode==62&&phase==2)assert(dup3(c->authority_peer,64,O_CLOEXEC)==64);
 if(mode==24&&phase==1)return 0;
 if(mode==25&&phase==2)return 0;
 if(mode==32)assert(!imortal_receiver_role_group_v2_run(&c->state,250,c->entries,prepare,c,&c->guardian,&c->authority));
 if(mode==33&&phase==1)c->entries[2]=evil;
 if(mode==34&&phase==1)c->guardian.stop=NULL;
 if(mode==35&&phase==1)close(c->fds[0]);
 if(mode==48&&phase==1)close(10);
 if(mode==49&&phase==2)assert(dup3(10,64,O_CLOEXEC)==64);
 if(mode==50&&phase==2)assert(!fcntl(10,F_SETFD,0));
 if(mode==51&&phase==2){struct timeval t={0,500000};assert(!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));}
 return 1;
}
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(mode<63);struct context c={0};assert(!pipe2(c.fds,O_CLOEXEC));assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);

 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));assert(pair[0]==5&&pair[1]==6&&dup3(pair[0],10,O_CLOEXEC)==10);close(pair[0]);c.authority_peer=pair[1];
 int one=1;struct timeval timeout={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));struct stat st;assert(!fstat(10,&st));c.authority=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino};memset(c.authority.scope_binding,9,32);
 if(mode!=47)assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));else assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==0);
 c.entered=mmap(NULL,4*sizeof(*c.entered),PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_SHARED,-1,0);assert(c.entered!=MAP_FAILED);c.evil=c.entered+3;
 for(unsigned i=0;i<4;i++)atomic_init(&c.entered[i],0);
 c.entries[0]=node;c.entries[1]=principal;c.entries[2]=control;c.guardian=(struct imortal_receiver_group_guardian){.fd_count=3,.supervisor_only_fds={c.fds[0],c.fds[1],c.authority_peer},.current=current,.contains=contains,.stop=stop,.empty=empty,.context=&c};memset(c.guardian.binding,7,32);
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

 if(mode==36||mode==57)assert(dup3(10,11,O_CLOEXEC)==11);
 if(mode==59)assert(dup3(c.fds[0],64,O_CLOEXEC)==64);
 if(mode==60)assert(dup3(c.authority_peer,64,O_CLOEXEC)==64);
 if(mode==37)close(10);
 if(mode==38)assert(!fcntl(10,F_SETFD,0));
 if(mode==39)assert(!fcntl(10,F_SETFL,fcntl(10,F_GETFL)&~O_NONBLOCK));
 if(mode==40)memset(c.authority.scope_binding,0,32);
 if(mode==41)c.guardian.supervisor_only_fds[2]=10;
 if(mode==42)c.authority.timeout_ms=500;
 if(mode==43){int zero=0;assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));}
 if(mode==44)c.authority.creator_pid++;
 if(mode==45)c.authority.version=1;
 if(mode==46)c.authority.role=2;
 if(mode==53)c.entries[2]=NULL;
 if(mode==55)close(c.authority_peer);
 
 if(mode==56)assert(send(c.authority_peer,"PUBLIC",6,MSG_NOSIGNAL)==6);
 if(mode==57)c.guardian.supervisor_only_fds[2]=11;
 pthread_t thread={0}; const int threaded=mode==58; if(threaded){assert(!pthread_create(&thread,NULL,worker,NULL));while(!atomic_load(&worker_ready))usleep(1000);}
 struct timespec start,end;assert(!clock_gettime(CLOCK_MONOTONIC,&start));
 int result=imortal_receiver_role_group_v2_run(&c.state,mode==7||mode==54?249:mode==8?15001:250,
  mode==9?NULL:c.entries,mode==10?NULL:prepare,&c,mode==11?NULL:&c.guardian,mode==52?NULL:&c.authority);
 for(unsigned i=0;i<150&&!result&&c.state.core.owns_group;i++){usleep(1000);result=imortal_receiver_role_group_v2_observe(&c.state);}
 assert(!clock_gettime(CLOCK_MONOTONIC,&end));
 unsigned before_ownership=(mode>=7&&mode<=23)||(mode>=36&&mode<=47)||(mode>=52&&mode<=55)||mode==57||mode==58||mode==59||mode==60;
 if(before_ownership){assert(!result&&!c.state.core.owns_group&&!c.stops);for(unsigned i=0;i<3;i++)assert(!atomic_load(&c.entered[i]));}
 else{
  assert(c.state.core.owns_group&&c.state.core.stop_requested&&c.stops==(mode==35?0u:1u));
  assert(result==!(mode==27||mode==28||mode==29||mode==35));
  assert(!c.state.core.children.completed);
  for(unsigned i=0;i<3;i++)if(c.state.core.children.children[i].pid>0){assert(c.state.core.children.retirement[i].reaped);assert(c.state.core.children.children[i].pidfd==-1&&c.state.core.children.children[i].bootstrap==-1);}
 }
 if(mode<=6||(mode>=30&&mode<=34)||mode==56)for(unsigned i=0;i<3;i++)assert(atomic_load(&c.entered[i])==1);
 if(mode==24||mode==25||mode==35||(mode>=48&&mode<=51)||mode==61||mode==62)for(unsigned i=0;i<3;i++)assert(!atomic_load(&c.entered[i]));
 assert(!atomic_load(c.evil));assert(c.state.used&&!c.state.core.busy);
 if(mode<6)assert(end.tv_sec-start.tv_sec<2);
 if(mode==30){pid_t child=fork();assert(child>=0);if(!child)_exit(imortal_receiver_role_group_v2_observe(&c.state)?1:0);int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
 unsigned stops=c.stops;assert(!imortal_receiver_role_group_v2_run(&c.state,250,c.entries,prepare,&c,&c.guardian,&c.authority));assert(c.stops==stops);
 for(unsigned i=0;i<2;i++)if(fcntl(c.fds[i],F_GETFD)>=0)close(c.fds[i]);
 if(fcntl(10,F_GETFD)>=0)close(10);
 if(fcntl(11,F_GETFD)>=0)close(11);
 if(fcntl(64,F_GETFD)>=0)close(64);
 if(fcntl(c.authority_peer,F_GETFD)>=0)close(c.authority_peer);
 if(threaded){atomic_store(&worker_stop,1);assert(!pthread_join(thread,NULL));}
 assert(!munmap(c.entered,4*sizeof(*c.entered)));return 0;
}



