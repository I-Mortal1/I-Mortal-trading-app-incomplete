#define _GNU_SOURCE
#include "projection_startup.h"
#include <sys/syscall.h>
#include <unistd.h>
static int owner(struct imortal_projection_startup *s){return s&&s->used&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&geteuid()!=0&&getuid()==geteuid()&&getgid()==getegid();}
static int fresh(struct imortal_projection_startup *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->wait.last.tv_sec||(now.tv_sec==s->wait.last.tv_sec&&now.tv_nsec<s->wait.last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-s->wait.started.tv_sec;long nanos=now.tv_nsec-s->wait.started.tv_nsec;
 if(nanos<0){seconds--;nanos+=1000000000;}
 return seconds>=0&&seconds<=15&&(uint64_t)seconds*1000+(unsigned long)nanos/1000000<s->wait.timeout_ms;
}
int imortal_projection_startup_begin(struct imortal_projection_startup *s,unsigned timeout,
 const struct imortal_receiver_result_channel *bootstrap,const struct imortal_receiver_result_channel *result,
 const struct imortal_receiver_result_channel *control,const struct imortal_receiver_result_claim *claim,
 const struct imortal_provider_authority a[2],const struct imortal_registry_profile *root,
 const struct imortal_receiver_lease_ports *lease,const struct imortal_receiver_principal_mapper *mapper,
 imortal_projection_bootstrap_current current,void *context){
 if(!s||s->used)return 0;
 s->used=1;s->busy=1;s->terminal=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!owner(s)||!bootstrap||!result||!control||!claim||!a||!root||!lease||!mapper||!current)goto deny;
 s->result=*result;s->control=*control;s->authorities[0]=a[0];s->authorities[1]=a[1];s->root=*root;s->lease=*lease;s->mapper=*mapper;
 if(!imortal_projection_wait_begin(&s->wait,timeout,bootstrap,claim,current,context))goto deny;
 s->terminal=0;s->busy=0;return 1;
deny:s->busy=0;return 0;
}
int imortal_projection_startup_step(struct imortal_projection_startup *s){
 if(!owner(s)||s->busy||s->terminal)return -1;
 s->busy=1;int result=imortal_projection_wait_step(&s->wait);
 if(result==1){
  s->terminal=1;
  int begun=imortal_receiver_projection_start(&s->wait.channel,&s->result,&s->control,&s->wait.claim,
   s->authorities,&s->root,&s->lease,&s->mapper,s->wait.current,s->wait.context);
  if(!begun)result=-1;
  else if(!fresh(s)){(void)imortal_receiver_principal_control_close();result=-1;}
 }else if(result<0)s->terminal=1;
 s->busy=0;return result;
}
