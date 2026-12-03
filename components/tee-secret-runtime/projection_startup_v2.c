#define _GNU_SOURCE
#include "projection_startup_v2.h"
#include <poll.h>
/* Fixed private compile-time reuse of the separately tested V2 metadata and
 * bootstrap core. No external preflight API or alternate inventory selector. */
static int startup_unused_entry(const struct imortal_receiver_result_channel *,const struct imortal_control_descriptor_v2 *,const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],const struct imortal_registry_profile *,const struct imortal_receiver_lease_ports *,const struct imortal_receiver_principal_mapper *,imortal_projection_bootstrap_current,void *) __attribute__((unused));
#define imortal_receiver_projection_v2_start startup_unused_entry
#include "receiver_projection_bootstrap_v2.c"
#undef imortal_receiver_projection_v2_start
static unsigned startup_attempted,startup_busy,startup_terminal,startup_steps,startup_timeout,startup_invoked;
static struct imortal_receiver_result_claim startup_claim;
static struct imortal_provider_authority startup_authorities[2];
static struct imortal_registry_profile startup_root;
static struct imortal_receiver_lease_ports startup_lease;
static struct imortal_receiver_principal_mapper startup_mapper;
static int startup_fresh(void){
 if(!v2_budget())return 0;
 time_t sec=v2_last.tv_sec-v2_started.tv_sec;long ns=v2_last.tv_nsec-v2_started.tv_nsec;if(ns<0){sec--;ns+=1000000000;}
 return sec>=0&&sec<=15&&(uint64_t)sec*1000000000+(uint64_t)ns<(uint64_t)startup_timeout*1000000;
}
static int startup_current(struct imortal_receiver_result_channel b,struct imortal_receiver_result_claim c,void *ignored){(void)ignored;return startup_fresh()&&v2_checked_current(b,c,NULL)&&startup_fresh();}
static int startup_live(void){return startup_fresh()&&startup_current(v2_bootstrap,startup_claim,NULL)&&startup_fresh();}
static int startup_deny(void){startup_terminal=1;if(!startup_invoked){close(7);startup_invoked=1;}startup_busy=0;return -1;}
int imortal_projection_startup_v2_begin(unsigned timeout,const struct imortal_receiver_result_channel *b,const struct imortal_control_descriptor_v2 *d,const struct imortal_receiver_result_claim *claim,const struct imortal_provider_authority a[2],const struct imortal_registry_profile *root,const struct imortal_receiver_lease_ports *lease,const struct imortal_receiver_principal_mapper *mapper,imortal_projection_bootstrap_current current,void *context){
 if(startup_attempted)return 0;
 startup_attempted=1;startup_busy=1;startup_terminal=1;startup_timeout=timeout;
 v2_attempted=1;v2_owner_pid=getpid();v2_owner_tid=(pid_t)syscall(SYS_gettid);
 if(timeout<250||timeout>15000||!b||!d||!claim||!a||!root||!lease||!mapper||!current||clock_gettime(CLOCK_MONOTONIC,&v2_started)){startup_deny();return 0;}
 v2_last=v2_started;v2_bootstrap=*b;v2_descriptors=*d;v2_current=current;v2_context=context;
 startup_claim=*claim;startup_authorities[0]=a[0];startup_authorities[1]=a[1];startup_root=*root;startup_lease=*lease;startup_mapper=*mapper;
 if(memcmp(v2_bootstrap.binding,startup_claim.channel_binding,32)||!startup_live()){startup_deny();return 0;}
 startup_terminal=0;startup_busy=0;return 1;
}
int imortal_projection_startup_v2_step(void){
 if(!startup_attempted||startup_busy||startup_terminal||getpid()!=v2_owner_pid||(pid_t)syscall(SYS_gettid)!=v2_owner_tid)return -1;
 startup_busy=1;
 if(++startup_steps>1024||!startup_live())return startup_deny();
 struct pollfd pending={.fd=7,.events=POLLIN};int count=poll(&pending,1,0);
 if(count<0||pending.revents&(POLLERR|POLLNVAL)||!startup_live())return startup_deny();
 if(!(pending.revents&POLLIN)){if(pending.revents)return startup_deny();startup_busy=0;return 0;}
 startup_invoked=1;startup_terminal=1;
 int begun=v2_core_start(&v2_bootstrap,&v2_descriptors.existing[0],&v2_descriptors.existing[1],&startup_claim,startup_authorities,&startup_root,&startup_lease,&startup_mapper,startup_current,NULL);
 if(!begun){startup_busy=0;return -1;}
 if(!startup_fresh()){(void)imortal_receiver_principal_control_v2_close();startup_busy=0;return -1;}
 startup_busy=0;return 1;
}
