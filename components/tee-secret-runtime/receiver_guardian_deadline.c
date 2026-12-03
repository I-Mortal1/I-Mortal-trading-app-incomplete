#define _GNU_SOURCE
#include "receiver_guardian_deadline.h"
#include <limits.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static int disjoint(const void *a,size_t an,const void *b,size_t bn){
 uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
 if(!a||!b||!an||!bn||x>UINTPTR_MAX-(an-1)||y>UINTPTR_MAX-(bn-1))return 0;
 return x+an-1<y||y+bn-1<x;
}
static int owner(const struct imortal_receiver_guardian_deadline *s){
 return s&&s->used==1&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&s->thread==s->owner;
}
static int sample(uint64_t *out){
 struct timespec now;
 if(clock_gettime(CLOCK_BOOTTIME,&now)||now.tv_sec<0||now.tv_nsec<0||now.tv_nsec>=1000000000L)return 0;
 uint64_t seconds=(uint64_t)now.tv_sec,nanos=(uint64_t)now.tv_nsec;
 if(seconds>(UINT64_MAX-nanos)/UINT64_C(1000000000))return 0;
 *out=seconds*UINT64_C(1000000000)+nanos;return 1;
}
int imortal_receiver_guardian_deadline_arm(struct imortal_receiver_guardian_deadline *s,unsigned duration_ms,const uint8_t binding[32]){
 if(!s||!disjoint(s,sizeof(*s),binding,32)||s->used||s->retired||s->integrity_failed)return 0;
 uint8_t copy[32];memcpy(copy,binding,sizeof(copy));
 s->used=1;s->armed=0;s->busy=1;s->retired=0;s->stop_taken=0;s->integrity_failed=0;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 s->last_ns=0;s->deadline_ns=0;memset(s->group_binding,0,sizeof(s->group_binding));
 unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=copy[i];
 uint64_t now,span=(uint64_t)duration_ms*UINT64_C(1000000);
 if(!owner(s)||!nonzero||!duration_ms||duration_ms>60000||!sample(&now)||s->retired||now>UINT64_MAX-span){s->retired=1;s->busy=0;return 0;}
 if(!owner(s)||s->busy!=1||s->stop_taken||s->integrity_failed||s->last_ns||s->deadline_ns){s->integrity_failed=1;s->retired=1;s->busy=0;return 0;}
 memcpy(s->group_binding,copy,sizeof(copy));s->last_ns=now;s->deadline_ns=now+span;s->armed=1;s->busy=0;return 1;
}
static int current_locked(struct imortal_receiver_guardian_deadline *s){
 if(s->retired||s->integrity_failed)return 0;
 const uint64_t last=s->last_ns,deadline=s->deadline_ns;
 const pid_t process=s->owner,thread=s->thread;
 uint8_t binding[32];memcpy(binding,s->group_binding,sizeof(binding));
 uint64_t now;int sampled=sample(&now);
 if(!owner(s)||s->armed!=1||s->owner!=process||s->thread!=thread||s->busy!=1||s->stop_taken||
    s->last_ns!=last||s->deadline_ns!=deadline||memcmp(binding,s->group_binding,32)){
  s->integrity_failed=1;s->retired=1;return 0;
 }
 if(!sampled||s->retired||s->integrity_failed||now<last||now>=deadline){s->retired=1;return 0;}
 s->last_ns=now;return 1;
}
int imortal_receiver_guardian_deadline_current(struct imortal_receiver_guardian_deadline *s){
 if(!s)return 0;
 if(!owner(s)||s->armed!=1){s->integrity_failed=1;s->retired=1;return 0;}
 if(s->busy){s->retired=1;return 0;}
 s->busy=1;int result=current_locked(s);s->busy=0;return result;
}
void imortal_receiver_guardian_deadline_retire(struct imortal_receiver_guardian_deadline *s){
 if(s&&s->used)s->retired=1;
}
int imortal_receiver_guardian_deadline_take_stop(struct imortal_receiver_guardian_deadline *s,const uint8_t binding[32]){
 if(!s||!owner(s)||s->armed!=1||s->busy||s->integrity_failed||!disjoint(s,sizeof(*s),binding,32)||s->stop_taken||memcmp(binding,s->group_binding,32))return 0;
 uint8_t copy[32];memcpy(copy,binding,sizeof(copy));
 unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=s->group_binding[i];
 if(!nonzero)return 0;
 s->busy=1;int result=0;
 int current=current_locked(s);
 if(memcmp(copy,binding,32)||memcmp(copy,s->group_binding,32)||!owner(s)||s->busy!=1){s->integrity_failed=1;s->retired=1;}
 if(!current&&!s->integrity_failed){s->stop_taken=1;result=1;}
 s->busy=0;return result;
}
