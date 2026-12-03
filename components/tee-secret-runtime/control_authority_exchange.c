#define _GNU_SOURCE
#include "control_authority_exchange.h"
#include "control_terminal_output.h"
#include "runtime_guard.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
static int begin_buffers_disjoint(const struct imortal_control_authority_exchange *s,
 const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,
 const struct imortal_control_authority_channel *c,const struct imortal_control_authority_ports *ports){
 const void *buffers[5]={s,a,p,c,ports};
 const size_t sizes[5]={sizeof(*s),sizeof(*a),sizeof(*p),sizeof(*c),sizeof(*ports)};
 for(unsigned i=0;i<5;i++)for(unsigned j=i+1;j<5;j++)
  if(buffers[i]&&buffers[j]&&!imortal_control_buffers_disjoint(buffers[i],sizes[i],buffers[j],sizes[j]))return 0;
 return 1;
}
static int owner(struct imortal_control_authority_exchange *s){return s&&s->used&&s->owner==getpid()&&s->owner==s->thread&&s->thread==(pid_t)syscall(SYS_gettid)&&geteuid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&imortal_runtime_guard_owner()!=0;}
static int fresh(struct imortal_control_authority_exchange *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->last.tv_sec||(now.tv_sec==s->last.tv_sec&&now.tv_nsec<s->last.tv_nsec))return 0;
 time_t sec=now.tv_sec-s->started.tv_sec;long ns=now.tv_nsec-s->started.tv_nsec;if(ns<0){sec--;ns+=1000000000;}
 if(sec<0||sec>5||(uint64_t)sec*1000+(unsigned long)ns/1000000>=s->reply.channel.timeout_ms)return 0;
 s->last=now;return 1;
}
int imortal_control_authority_exchange_begin(struct imortal_control_authority_exchange *s,const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,const struct imortal_control_authority_channel *c,unsigned writer,unsigned uid,unsigned gid,unsigned op,const struct imortal_control_authority_ports *ports){
 if(!s)return 0;
 if(!begin_buffers_disjoint(s,a,p,c,ports))return 0;
 if(s->used){s->finished=1;return 0;}
 s->used=1;s->busy=1;s->finished=I_MORTAL_CONTROL_STAGING;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!owner(s)||!a||!p||!c||!ports||!ports->clock||!ports->current||(op!=1&&op!=2)||clock_gettime(CLOCK_MONOTONIC,&s->started))goto denied;
 s->last=s->started;
 const struct imortal_control_admission claim=*a;const struct imortal_control_approval_profile profile=*p;const struct imortal_control_authority_channel channel=*c;const struct imortal_control_authority_ports trusted=*ports;
 s->reply.channel=channel;
 if(!imortal_control_authority_channel_check(&channel)||!fresh(s)||
  !imortal_control_nonce_request(&s->nonce,&claim,&profile,op,s->request)||s->finished!=I_MORTAL_CONTROL_STAGING||!fresh(s)||
  !imortal_control_approval_begin(&s->approval,&profile,s->request,132,trusted.clock,trusted.current,trusted.context)||s->finished!=I_MORTAL_CONTROL_STAGING||!fresh(s)||
  !imortal_control_authority_reply_begin(&s->reply,&channel,writer,uid,gid,s->request)||s->finished!=I_MORTAL_CONTROL_STAGING||!fresh(s))goto denied;
 s->finished=0;s->busy=0;return 1;
denied:s->finished=I_MORTAL_CONTROL_RETIRED;s->busy=0;return 0;
}
int imortal_control_authority_exchange_step(struct imortal_control_authority_exchange *s,uint64_t *expires){
 if(!imortal_control_terminal_output(s,sizeof(*s),s?&s->used:NULL,s?&s->finished:NULL,expires,sizeof(*expires)))return -1;
 if(!owner(s)||s->busy){s->finished=1;return -1;}
 s->busy=1;s->finished=I_MORTAL_CONTROL_VERIFYING;int result=-1;
 if(++s->steps>1024||!fresh(s)||!imortal_control_authority_channel_check(&s->reply.channel)||!fresh(s))goto done;
 if(!s->sent){
  ssize_t n=send(10,s->request,132,MSG_DONTWAIT|MSG_NOSIGNAL);
  if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){if(fresh(s))result=0;goto done;}
  if(n!=132||!fresh(s))goto done;
  s->sent=1;
 }
 unsigned char response[120];int received=imortal_control_authority_reply_step(&s->reply,response);
 if(s->finished!=I_MORTAL_CONTROL_VERIFYING||!fresh(s)||received<0)goto done;
 if(!received){result=0;goto done;}
 if(!imortal_control_approval_verify(&s->approval,response,120,expires)||s->finished!=I_MORTAL_CONTROL_VERIFYING||!fresh(s))goto done;
 result=1;
done:
 if(s->finished!=I_MORTAL_CONTROL_VERIFYING)result=-1;
 s->finished=result==0?0:I_MORTAL_CONTROL_RETIRED;
 if(result!=1)*expires=0;
 s->busy=0;return result;
}
