#define _GNU_SOURCE
#include "receiver_guardian_group_v2.h"
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
static int owner(struct imortal_receiver_guardian_group_v2 *s){return s&&s->used&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&s->owner==s->thread&&getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid();}
static int basic(struct imortal_receiver_guardian_group_v2 *s){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};return owner(s)&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
int imortal_receiver_guardian_group_v2_run(struct imortal_receiver_guardian_group_v2 *s,unsigned timeout,int (*const entries[3])(void *),int (*prepare)(unsigned,const struct imortal_provider_child [3],void *),void *context,const struct imortal_receiver_group_guardian *upstream,int directory_fd,const struct imortal_receiver_cgroup_pin *pin,const struct imortal_control_authority_channel *authority){
 if(!s||s->used)return 0;
 s->used=1;s->busy=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);int result=0;
 if(!basic(s)||!entries||!entries[0]||!entries[1]||!entries[2]||!prepare||!upstream||!pin||!authority)goto done;
 int (*const copied_entries[3])(void *)={entries[0],entries[1],entries[2]};
 const struct imortal_receiver_group_guardian copied_upstream=*upstream;
 const struct imortal_receiver_cgroup_pin copied_pin=*pin;
 const struct imortal_control_authority_channel copied_authority=*authority;
 if(!imortal_receiver_guardian_adapter_init(&s->adapter,&copied_upstream,directory_fd,&copied_pin,&s->kernel)||!basic(s))goto done;
 result=imortal_receiver_role_group_v2_run(&s->roles,timeout,copied_entries,prepare,context,&s->kernel,&copied_authority);
done:s->busy=0;return result;
}
int imortal_receiver_guardian_group_v2_observe(struct imortal_receiver_guardian_group_v2 *s){return owner(s)&&!s->busy?imortal_receiver_role_group_v2_observe(&s->roles):0;}
