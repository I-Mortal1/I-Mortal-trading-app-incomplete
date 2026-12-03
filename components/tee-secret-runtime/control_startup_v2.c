#define _GNU_SOURCE
#include "control_startup_v2.h"
static int control_projection_begin(unsigned,const struct imortal_receiver_result_channel *,const struct imortal_control_descriptor_v2 *,const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],const struct imortal_registry_profile *,const struct imortal_receiver_lease_ports *,const struct imortal_receiver_principal_mapper *,imortal_projection_bootstrap_current,void *);
static int control_projection_step(void);
/* Closed compile-time composition, not a runtime loader or selectable timer.
 * Previous V2 source/ABI remain unchanged; internal timestamp is bound to the
 * ORIGINAL entry time after staging, never a fresh post-configuration budget. */
#define imortal_projection_startup_v2_begin control_projection_begin
#define imortal_projection_startup_v2_step control_projection_step
#include "projection_startup_v2.c"
#undef imortal_projection_startup_v2_step
#undef imortal_projection_startup_v2_begin
static unsigned host_attempted,host_busy,host_terminal,host_limit,host_limit_set,host_reader_owned,host_projection_owned,host_factory_ready;
static pid_t host_owner,host_thread;
static struct timespec host_started,host_last;
static struct imortal_control_startup_v2_ports host_ports;
static struct imortal_control_bootstrap_v2 host_configuration;
static int host_fresh(void){
 struct timespec now;if(!host_attempted||getpid()!=host_owner||(pid_t)syscall(SYS_gettid)!=host_thread||host_owner!=host_thread||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<host_last.tv_sec||(now.tv_sec==host_last.tv_sec&&now.tv_nsec<host_last.tv_nsec))return 0;
 time_t sec=now.tv_sec-host_started.tv_sec;long ns=now.tv_nsec-host_started.tv_nsec;if(ns<0){sec--;ns+=1000000000;}
 if(sec<0||sec>15||(uint64_t)sec*1000000000+(uint64_t)ns>=(uint64_t)host_limit*1000000)return 0;
 host_last=now;return 1;
}
static int host_deny(void){
 host_terminal=1;if(!host_reader_owned){close(9);host_reader_owned=1;}
 if(host_factory_ready){(void)imortal_receiver_principal_control_v2_close();host_factory_ready=0;}
 else if(host_projection_owned)(void)startup_deny();else{close(7);host_projection_owned=1;}
 host_busy=0;return -1;
}
static int host_configuration_current(struct imortal_control_bootstrap_v2 c,const uint8_t digest[32],void *ignored){
 (void)ignored;if(!host_limit_set){host_limit=c.base.startup_ms;host_limit_set=1;}else if(host_limit!=c.base.startup_ms)return 0;
 return host_fresh()&&host_ports.configuration_current(c,digest,host_ports.configuration_context)==1&&host_fresh();
}
static int host_publisher_current(struct imortal_receiver_result_channel c,struct imortal_receiver_result_claim claim,void *ignored){(void)ignored;return host_fresh()&&host_ports.publisher_current(c,claim,host_ports.publisher_context)==1&&host_fresh();}
int imortal_control_startup_v2_begin(const uint8_t expected_hash[32],const uint8_t expected_policy[32],const struct imortal_control_startup_v2_ports *ports){
 if(host_attempted||(pid_t)syscall(SYS_gettid)!=getpid())return 0;
 host_attempted=1;host_busy=1;host_terminal=1;host_limit=15000;host_owner=getpid();host_thread=(pid_t)syscall(SYS_gettid);
 if(!expected_hash||!expected_policy||!ports||clock_gettime(CLOCK_MONOTONIC,&host_started)){host_deny();return 0;}
 host_last=host_started;host_ports=*ports;uint8_t hash[32],policy[32];memcpy(hash,expected_hash,32);memcpy(policy,expected_policy,32);
 if(!host_ports.configuration_current||!host_ports.publisher_current||!host_ports.principal_clock||!host_ports.principal_admission||!host_ports.principal_current||!host_ports.lease.clock||!host_ports.lease.current||!host_ports.lease.admitted||!host_ports.lease.identity||!host_ports.lease.adopt||!host_ports.lease.adoption_current||!host_fresh()){host_deny();return 0;}
 host_reader_owned=1;
 if(!imortal_control_bootstrap_input_v2(hash,policy,host_configuration_current,NULL,&host_configuration)||!host_limit_set||!host_fresh()){host_deny();return 0;}
 struct imortal_receiver_principal_mapper mapper={.profile=host_configuration.base.principal,.clock=host_ports.principal_clock,.admission=host_ports.principal_admission,.current=host_ports.principal_current,.context=host_ports.principal_context};
 host_projection_owned=1;
 if(!control_projection_begin(host_limit,&host_configuration.base.channels[4],&host_configuration.descriptors,&host_configuration.base.claim,host_configuration.base.authorities,&host_configuration.base.result,&host_ports.lease,&mapper,host_publisher_current,NULL)||!host_fresh()){host_deny();return 0;}
 /* Reuse the fixed private V2 coordinator with the original entry timestamp.
  * Keep its latest monotonic observation; do not roll back either clock. */
 v2_started=host_started;
 if(!host_fresh()||!startup_fresh()){host_deny();return 0;}
 host_terminal=0;host_busy=0;return 1;
}
int imortal_control_startup_v2_step(void){
 if(!host_attempted||host_busy||host_terminal||getpid()!=host_owner||(pid_t)syscall(SYS_gettid)!=host_thread)return -1;
 host_busy=1;if(!host_fresh())return host_deny();
 int result=control_projection_step();if(result==1)host_factory_ready=1;
 if(result<0||!host_fresh())return host_deny();
 if(result)host_terminal=1;
 host_busy=0;return result;
}
