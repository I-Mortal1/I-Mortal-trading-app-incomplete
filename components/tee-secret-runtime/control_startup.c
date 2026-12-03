#define _GNU_SOURCE
#include "control_startup.h"
#include <sys/syscall.h>
#include <unistd.h>
static int owner(struct imortal_control_startup *s){return s&&s->used&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&geteuid()!=0&&getuid()==geteuid()&&getgid()==getegid();}
static int fresh(struct imortal_control_startup *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->last.tv_sec||(now.tv_sec==s->last.tv_sec&&now.tv_nsec<s->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-s->started.tv_sec;long nanos=now.tv_nsec-s->started.tv_nsec;if(nanos<0){seconds--;nanos+=1000000000;}
 if(seconds<0||seconds>15||(uint64_t)seconds*1000+(unsigned long)nanos/1000000>=s->configuration.startup_ms)return 0;
 s->last=now;return 1;
}
static int publisher(struct imortal_receiver_result_channel channel,struct imortal_receiver_result_claim claim,void *context){
 struct imortal_control_startup *s=context;
 return owner(s)&&fresh(s)&&s->ports.publisher_current(channel,claim,s->ports.publisher_context)==1&&fresh(s);
}
int imortal_control_startup_begin(struct imortal_control_startup *s,const uint8_t hash[32],const uint8_t policy[32],const struct imortal_control_startup_ports *ports){
 if(!s||s->used)return 0;
 s->used=1;s->busy=1;s->terminal=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!owner(s)||!ports||clock_gettime(CLOCK_MONOTONIC,&s->started))goto denied;
 s->last=s->started;s->ports=*ports;
 const struct imortal_control_startup_ports *p=&s->ports;
 if(!p->configuration_current||!p->publisher_current||!p->principal_clock||!p->principal_admission||!p->principal_current||
  !p->lease.clock||!p->lease.current||!p->lease.admitted||!p->lease.identity||!p->lease.adopt||!p->lease.adoption_current)goto denied;
 if(!imortal_control_bootstrap_input(hash,policy,p->configuration_current,p->configuration_context,&s->configuration)||!fresh(s))goto denied;
 struct imortal_receiver_principal_mapper mapper={.profile=s->configuration.principal,.clock=p->principal_clock,.admission=p->principal_admission,.current=p->principal_current,.context=p->principal_context};
 if(!imortal_projection_startup_begin(&s->projection,s->configuration.startup_ms,
  &s->configuration.channels[4],&s->configuration.channels[0],&s->configuration.channels[1],
  &s->configuration.claim,s->configuration.authorities,&s->configuration.result,&p->lease,&mapper,publisher,s)||!fresh(s))goto denied;
 s->terminal=0;s->busy=0;return 1;
denied:s->busy=0;return 0;
}
int imortal_control_startup_step(struct imortal_control_startup *s){
 if(!owner(s)||s->busy||s->terminal)return -1;
 s->busy=1;int result=-1;
 if(fresh(s)){
  result=imortal_projection_startup_step(&s->projection);
  if(result>=0&&!fresh(s)){if(result==1)(void)imortal_receiver_principal_control_close();result=-1;}
 }
 if(result)s->terminal=1;
 s->busy=0;return result;
}
