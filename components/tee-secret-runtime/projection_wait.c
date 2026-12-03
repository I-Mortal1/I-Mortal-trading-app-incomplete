#define _GNU_SOURCE
#include "projection_wait.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
static int owner(struct imortal_projection_wait *s){return s&&s->used&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&geteuid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&imortal_runtime_guard_owner()!=0;}
static int fresh(struct imortal_projection_wait *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->last.tv_sec||(now.tv_sec==s->last.tv_sec&&now.tv_nsec<s->last.tv_nsec)||now.tv_sec<s->started.tv_sec)return 0;
 time_t seconds=now.tv_sec-s->started.tv_sec;long nanos=now.tv_nsec-s->started.tv_nsec;
 if(nanos<0){seconds--;nanos+=1000000000;}
 if(seconds<0||seconds>15||(uint64_t)seconds*1000+(unsigned long)nanos/1000000>=s->timeout_ms)return 0;
 s->last=now;return 1;
}
static int channel(struct imortal_projection_wait *s){
 const int inventory[]={3,4,5,6,7};const struct imortal_receiver_result_channel *p=&s->channel;
 struct stat st;int flags=fcntl(7,F_GETFD),type=0,pass=0;struct ucred creator;struct sockaddr_un address={0};
 socklen_t n=sizeof(type),m=sizeof(pass),k=sizeof(creator),a=sizeof(address);
 return p->version==1&&p->creator_pid>0&&p->actor_pid>0&&p->actor_pid!=getpid()&&p->creator_uid&&p->creator_gid&&p->actor_uid&&p->actor_gid&&
  flags>=0&&(flags&FD_CLOEXEC)&&!imortal_runtime_guard_null_standard_streams()&&!imortal_runtime_guard_inherited_descriptors(inventory,5)&&
  !fstat(7,&st)&&S_ISSOCK(st.st_mode)&&(uint64_t)st.st_dev==p->device&&(uint64_t)st.st_ino==p->inode&&
  !getsockopt(7,SOL_SOCKET,SO_TYPE,&type,&n)&&n==sizeof(type)&&type==SOCK_SEQPACKET&&
  !getsockopt(7,SOL_SOCKET,SO_PASSCRED,&pass,&m)&&m==sizeof(pass)&&pass==1&&
  !getsockname(7,(struct sockaddr *)&address,&a)&&address.sun_family==AF_UNIX&&
  !getsockopt(7,SOL_SOCKET,SO_PEERCRED,&creator,&k)&&k==sizeof(creator)&&creator.pid==p->creator_pid&&creator.uid==p->creator_uid&&creator.gid==p->creator_gid;
}
static int current(struct imortal_projection_wait *s){return fresh(s)&&channel(s)&&s->current(s->channel,s->claim,s->context)==1&&fresh(s)&&channel(s);}
int imortal_projection_wait_begin(struct imortal_projection_wait *s,unsigned timeout,
 const struct imortal_receiver_result_channel *input,const struct imortal_receiver_result_claim *claim,imortal_projection_bootstrap_current callback,void *context){
 if(!s||s->used)return 0;
 s->used=1;s->busy=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);s->terminal=1;
 if(!owner(s)||timeout<250||timeout>15000||!input||!claim||!callback)return 0;
 s->channel=*input;s->claim=*claim;s->current=callback;s->context=context;s->timeout_ms=timeout;
 unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=s->channel.binding[i];
 if(!nonzero||memcmp(s->channel.binding,s->claim.channel_binding,32)||clock_gettime(CLOCK_MONOTONIC,&s->started))return 0;
 s->last=s->started;if(!current(s))return 0;
 s->terminal=0;s->busy=0;return 1;
}
int imortal_projection_wait_step(struct imortal_projection_wait *s){
 if(!owner(s)||s->busy||s->terminal)return -1;
 s->busy=1;int result=-1;
 if(++s->steps>1024||!current(s))goto done;
 struct pollfd pending={.fd=7,.events=POLLIN};int count=poll(&pending,1,0);
 if(count<0||pending.revents&(POLLERR|POLLNVAL)||!current(s))goto done;
 if(pending.revents&POLLIN)result=1;
 else if(!pending.revents)result=0;
done:if(result)s->terminal=1;s->busy=0;return result;
}
