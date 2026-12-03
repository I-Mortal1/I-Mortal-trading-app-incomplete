#define _GNU_SOURCE
#include "control_host_v2.h"
#include "runtime_guard.h"
#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
_Static_assert(ATOMIC_INT_LOCK_FREE==2,"I_Mortal lock-free host attempt guard required");
static atomic_uint attempted;
struct budget {struct timespec start,last;unsigned milliseconds;};
static int clock_value_valid(const struct timespec *value){
 return value->tv_sec>=0&&value->tv_nsec>=0&&value->tv_nsec<1000000000L;
}
static int fresh(struct budget *b){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||!clock_value_valid(&now)||now.tv_sec<b->last.tv_sec||(now.tv_sec==b->last.tv_sec&&now.tv_nsec<b->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-b->start.tv_sec;long nanos=now.tv_nsec-b->start.tv_nsec;if(nanos<0){seconds--;nanos+=1000000000;}
 if(seconds<0||seconds>15||(uint64_t)seconds*1000+(unsigned long)nanos/1000000>=b->milliseconds)return 0;
 b->last=now;return 1;
}
static int environment(void){
 unsigned found=0,count=0;for(char **p=environ;p&&*p;p++){
  if(++count>2)return 0;
  unsigned bit=!strcmp(*p,"OPENSSL_CONF=/etc/imortal-openssl.cnf")?1:!strcmp(*p,"OPENSSL_MODULES=/tmp/no-provider-modules")?2:0;
  if(!bit||(found&bit))return 0;
  found|=bit;
 }return count==2&&found==3;
}
static int current(const struct imortal_control_host_v2_admission *a,struct budget *b){
 uint8_t binding[32];memcpy(binding,a->policy_binding,32);
 return fresh(b)&&a->current(binding,a->context)==1&&!memcmp(binding,a->policy_binding,32)&&fresh(b);
}
static int pause_step(void){struct timespec delay={0,1000000};return nanosleep(&delay,NULL)==0;}
int imortal_control_host_v2_entry(int argc,char **argv){
 if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)!=0)return 77;
 struct budget budget={.milliseconds=15000};
 if(clock_gettime(CLOCK_MONOTONIC,&budget.start)||!clock_value_valid(&budget.start))return 77;
 budget.last=budget.start;
 const int fds[]={3,4,5,6,7,9,10};
 if(argc!=1||!argv||!argv[0]||strcmp(argv[0],"imortal-native-control-v2")||argv[1]||geteuid()==0||getuid()!=geteuid()||getgid()!=getegid()||syscall(SYS_gettid)!=getpid()||
  !environment()||imortal_runtime_guard_owner()==0||imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(fds,7))return 77;
 struct imortal_control_host_v2_admission supplied={0};
 if(imortal_control_host_v2_enroll(&supplied)!=1)return 77;
 const struct imortal_control_host_v2_admission admitted=supplied;
 int valid=0,begun=0;
 if(!admitted.retire)return 77;
 if(!admitted.current||admitted.total_ms<250||admitted.total_ms>15000||admitted.root.role!=IMORTAL_ROOT_NATIVE_CONTROL)goto done;
 budget.milliseconds=admitted.total_ms;
 if(!current(&admitted,&budget))goto done;
 struct imortal_receiver_root_policy layout=admitted.root;layout.role=IMORTAL_ROOT_PRINCIPAL;
 if(!imortal_receiver_root_policy_check(&layout)||!current(&admitted,&budget)||!imortal_control_startup_v2_begin(admitted.configuration_sha256,admitted.policy_binding,&admitted.startup)||!current(&admitted,&budget))goto done;
 for(unsigned step=0;step<1024;step++){
  if(!current(&admitted,&budget))goto done;
  int result=imortal_control_startup_v2_step();
  if(result==1)begun=1;
  if(!current(&admitted,&budget)||result<0)goto done;
  if(result==1)break;
  if(!pause_step())goto done;
 }
 if(!begun)goto done;
 for(unsigned step=0;step<8192;step++){
  if(!current(&admitted,&budget))goto done;
  int result=imortal_receiver_principal_control_v2_step();
  if(!current(&admitted,&budget)||result<0)goto done;
  if(result==2){valid=1;break;}
  if(!pause_step())goto done;
 }
done:
 if(begun&&!imortal_receiver_principal_control_v2_close())valid=0;
 /* Check currentness while the owned context is still alive. Retirement may
  * destroy that context; no provider callback may follow it. A failed check
  * must never suppress the sole owned retirement attempt. */
 if(valid&&!current(&admitted,&budget))valid=0;
 uint8_t binding[32];memcpy(binding,admitted.policy_binding,32);
 if(admitted.retire(binding,admitted.context)!=1||memcmp(binding,admitted.policy_binding,32))valid=0;
 if(valid&&!fresh(&budget))valid=0;
 return valid?0:77;
}
