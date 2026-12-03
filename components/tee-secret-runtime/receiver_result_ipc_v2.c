#define _GNU_SOURCE
#include "receiver_result_ipc_v2.h"
#include "runtime_guard.h"
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static struct imortal_receiver_result_ipc_v2 *v2_bound;
static unsigned v2_attempted;
static int v2_owner(void){return v2_bound&&v2_bound->used&&v2_bound->owner==getpid()&&v2_bound->owner==v2_bound->thread&&v2_bound->thread==(pid_t)syscall(SYS_gettid);}
static int v2_budget(void){
 if(!v2_owner())return 0;
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<v2_bound->last.tv_sec||(now.tv_sec==v2_bound->last.tv_sec&&now.tv_nsec<v2_bound->last.tv_nsec))return 0;
 time_t sec=now.tv_sec-v2_bound->started.tv_sec;long ns=now.tv_nsec-v2_bound->started.tv_nsec;if(ns<0){sec--;ns+=1000000000;}
 if(sec<0||sec>=15)return 0;
 v2_bound->last=now;return 1;
}
static int v2_inventory_bridge(const int *fds,size_t count){
 const int exact[]={3,4,5,6};
 return fds&&count==4&&!memcmp(fds,exact,sizeof(exact))&&v2_budget()&&imortal_control_descriptor_v2_check(&v2_bound->descriptors)&&v2_budget()?0:-1;
}
static int v2_core_begin(struct imortal_receiver_result_ipc *,const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],const struct imortal_registry_profile *,imortal_provider_clock,imortal_receiver_message_current,imortal_registry_admission,imortal_receiver_result_identity,imortal_receiver_result_adopt,void *);
static int v2_core_step(struct imortal_receiver_result_ipc *);
/* Compile-time reuse only, not runtime callback/selector or an alternate proof.
 * The original file is hashed as a dependency and its V1 build is unchanged. */
#define imortal_runtime_guard_inherited_descriptors v2_inventory_bridge
#define imortal_receiver_result_ipc_begin v2_core_begin
#define imortal_receiver_result_ipc_step v2_core_step
#include "receiver_result_ipc.c"
#undef imortal_receiver_result_ipc_step
#undef imortal_receiver_result_ipc_begin
#undef imortal_runtime_guard_inherited_descriptors
int imortal_receiver_result_ipc_v2_begin(struct imortal_receiver_result_ipc_v2 *s,const struct imortal_control_descriptor_v2 *descriptors,const struct imortal_receiver_result_claim *claim,const struct imortal_provider_authority authorities[2],const struct imortal_registry_profile *root,imortal_provider_clock clock,imortal_receiver_message_current current,imortal_registry_admission admitted,imortal_receiver_result_identity identity,imortal_receiver_result_adopt adopt,void *context){
 if(!s||s->used||v2_attempted)return 0;
 v2_attempted=1;s->used=1;s->busy=1;s->finished=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!descriptors||s->owner!=s->thread||clock_gettime(CLOCK_MONOTONIC,&s->started))goto done;
 s->last=s->started;s->descriptors=*descriptors;v2_bound=s;
 if(!v2_budget()||!imortal_control_descriptor_v2_check(&s->descriptors)||!v2_budget()||
  !v2_core_begin(&s->core,&s->descriptors.existing[0],claim,authorities,root,clock,current,admitted,identity,adopt,context)||!v2_budget())goto done;
 s->finished=0;s->busy=0;return 1;
done:s->busy=0;return 0;
}
int imortal_receiver_result_ipc_v2_step(struct imortal_receiver_result_ipc_v2 *s){
 if(s!=v2_bound||!v2_owner()||s->busy||s->finished)return -1;
 s->busy=1;int result=-1;
 if(v2_budget()){result=v2_core_step(&s->core);if(!v2_budget()){deny(&s->core);result=-1;}}
 else deny(&s->core);
 if(result)s->finished=1;
 s->busy=0;return result;
}
