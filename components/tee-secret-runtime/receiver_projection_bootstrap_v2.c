#define _GNU_SOURCE
#include "receiver_projection_bootstrap_v2.h"
#include "control_authority_guarded.h"
#include "runtime_guard.h"
#include <linux/capability.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static unsigned v2_attempted;
static pid_t v2_owner_pid,v2_owner_tid;
static struct timespec v2_started,v2_last;
static struct imortal_control_descriptor_v2 v2_descriptors;
static struct imortal_receiver_result_channel v2_bootstrap;
static imortal_projection_bootstrap_current v2_current;
static void *v2_context;
static int v2_budget(void){
 struct timespec now;if(!v2_attempted||getpid()!=v2_owner_pid||(pid_t)syscall(SYS_gettid)!=v2_owner_tid||v2_owner_pid!=v2_owner_tid||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<v2_last.tv_sec||(now.tv_sec==v2_last.tv_sec&&now.tv_nsec<v2_last.tv_nsec))return 0;
 time_t sec=now.tv_sec-v2_started.tv_sec;long ns=now.tv_nsec-v2_started.tv_nsec;if(ns<0){sec--;ns+=1000000000;}if(sec<0||sec>=15)return 0;v2_last=now;return 1;
}
static int v2_preguard_ready(void){
 struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};
 return v2_budget()&&imortal_runtime_guard_owner()!=0&&getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;
}
static int v2_inventory_six(const int *input,size_t count){
 const int expected[]={3,4,5,6,10},six[]={3,4,5,6,7,10};
 return input&&count==5&&!memcmp(input,expected,sizeof(expected))?imortal_runtime_guard_inherited_descriptors(six,6):-1;
}
static int v2_preflight(const struct imortal_control_descriptor_v2 *);
/* Fixed compile-time reuse of the unchanged kernel metadata checker. This
 * PRIVATE pre-guard variant accepts exactly six startup FDs, never weakens the
 * exported guarded V2 checker or the legacy allowlists. Source/header closure
 * is pinned; no runtime selector or callback chooses code/inventory. */
#define imortal_control_authority_guarded_metadata_ready v2_preguard_ready
#define imortal_runtime_guard_inherited_descriptors v2_inventory_six
#define imortal_control_descriptor_v2_check v2_preflight
#include "control_descriptor_v2.c"
#undef imortal_control_descriptor_v2_check
#undef imortal_runtime_guard_inherited_descriptors
#undef imortal_control_authority_guarded_metadata_ready
static int v2_all_startup(void){
 const struct imortal_receiver_result_channel *p=&v2_bootstrap;struct stat st;
 if(!v2_preflight(&v2_descriptors)||p->version!=1||p->creator_pid<=0||p->actor_pid<=0||p->actor_pid==getpid()||!p->creator_uid||!p->creator_gid||!p->actor_uid||!p->actor_gid||!nonzero(p->binding)||!socket_metadata(7,SOCK_SEQPACKET,(unsigned)p->creator_pid,p->creator_uid,p->creator_gid,p->device,p->inode,&st))return 0;
 for(unsigned i=0;i<4;i++)if(p->device==v2_descriptors.existing[i].device&&p->inode==v2_descriptors.existing[i].inode)return 0;
 return !(p->device==v2_descriptors.authority.device&&p->inode==v2_descriptors.authority.inode)&&v2_budget();
}
static int v2_same(const struct imortal_receiver_result_channel *a,const struct imortal_receiver_result_channel *b){return a->version==b->version&&a->creator_pid==b->creator_pid&&a->actor_pid==b->actor_pid&&a->creator_uid==b->creator_uid&&a->creator_gid==b->creator_gid&&a->actor_uid==b->actor_uid&&a->actor_gid==b->actor_gid&&a->device==b->device&&a->inode==b->inode&&!memcmp(a->binding,b->binding,32);}
static int v2_boot_inventory(const int *input,size_t count){const int expected[]={3,4,5,6,7},six[]={3,4,5,6,7,10};return input&&count==5&&!memcmp(input,expected,sizeof(expected))?imortal_runtime_guard_inherited_descriptors(six,6):-1;}
static int v2_checked_current(struct imortal_receiver_result_channel b,struct imortal_receiver_result_claim c,void *ignored){(void)ignored;return v2_same(&b,&v2_bootstrap)&&v2_all_startup()&&v2_current(b,c,v2_context)==1&&v2_all_startup();}
static int v2_install_guards(void){return !v2_budget()||imortal_runtime_guard_init()||!imortal_control_authority_guarded_lock_v2()||!imortal_control_descriptor_v2_check(&v2_descriptors)||!v2_budget()?-1:0;}
static int v2_factory(const struct imortal_receiver_result_channel *r,const struct imortal_receiver_result_channel *c,const struct imortal_receiver_result_claim *claim,const struct imortal_provider_authority a[2],const struct imortal_registry_profile *root,const struct imortal_receiver_lease_ports *lease,const struct imortal_receiver_principal_mapper *mapper){if(!v2_same(r,&v2_descriptors.existing[0])||!v2_same(c,&v2_descriptors.existing[1])||!v2_budget()||!imortal_receiver_principal_control_v2_begin(&v2_descriptors,claim,a,root,lease,mapper))return 0;if(!v2_budget()){(void)imortal_receiver_principal_control_v2_close();return 0;}return 1;}
static int v2_packet(const struct imortal_receiver_result_claim *,const uint8_t *,size_t,uint8_t [1336]);
static int v2_core_start(const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],const struct imortal_registry_profile *,const struct imortal_receiver_lease_ports *,const struct imortal_receiver_principal_mapper *,imortal_projection_bootstrap_current,void *);
#define imortal_runtime_guard_inherited_descriptors v2_boot_inventory
#define imortal_runtime_guard_init v2_install_guards
#define imortal_receiver_principal_control_begin v2_factory
#define imortal_receiver_projection_packet v2_packet
#define imortal_receiver_projection_start v2_core_start
#include "receiver_projection_bootstrap.c"
#undef imortal_receiver_projection_start
#undef imortal_receiver_projection_packet
#undef imortal_receiver_principal_control_begin
#undef imortal_runtime_guard_init
#undef imortal_runtime_guard_inherited_descriptors
int imortal_receiver_projection_v2_start(const struct imortal_receiver_result_channel *b,const struct imortal_control_descriptor_v2 *d,const struct imortal_receiver_result_claim *claim,const struct imortal_provider_authority a[2],const struct imortal_registry_profile *root,const struct imortal_receiver_lease_ports *lease,const struct imortal_receiver_principal_mapper *mapper,imortal_projection_bootstrap_current current,void *context){
 if(v2_attempted)return 0;
 v2_attempted=1;v2_owner_pid=getpid();v2_owner_tid=(pid_t)syscall(SYS_gettid);
 if(!b||!d||!claim||!a||!root||!lease||!mapper||!current||clock_gettime(CLOCK_MONOTONIC,&v2_started)){close(7);return 0;}
 v2_last=v2_started;v2_bootstrap=*b;v2_descriptors=*d;v2_current=current;v2_context=context;
 if(!v2_all_startup()){close(7);return 0;}
 return v2_core_start(&v2_bootstrap,&v2_descriptors.existing[0],&v2_descriptors.existing[1],claim,a,root,lease,mapper,v2_checked_current,NULL);
}
