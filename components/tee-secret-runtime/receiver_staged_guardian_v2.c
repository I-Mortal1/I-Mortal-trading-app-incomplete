#define _GNU_SOURCE
#include "receiver_staged_guardian_v2.h"
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <linux/magic.h>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
static int single_thread(void){
    DIR *directory=opendir("/proc/self/task");if(!directory)return 0;
    struct statfs fs;unsigned entries=0,threads=0;int valid=0;
    if(fstatfs(dirfd(directory),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
    for(;;){errno=0;struct dirent *entry=readdir(directory);if(!entry){valid=!errno&&threads==1;break;}if(++entries>64)break;
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        threads++;if(threads>1)break;
    }
done:if(closedir(directory))valid=0;return valid;
}
static int basic(void){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};return getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&syscall(SYS_gettid)==getpid()&&single_thread()&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
static int owner(struct imortal_receiver_staged_guardian_v2 *s){return s&&s->used&&s->owner==getpid()&&basic();}
int imortal_receiver_staged_guardian_v2_run(struct imortal_receiver_staged_guardian_v2 *s,unsigned timeout,const uint8_t scopes[3][32],int (*stage)(unsigned,void *),int (*const entries[3])(void *),int (*admit)(const struct imortal_provider_child [3],void *),void *context,const struct imortal_receiver_group_guardian *upstream,int directory,const struct imortal_receiver_cgroup_pin *pin){
 if(!s||s->used)return 0;
 s->used=1;s->busy=1;s->owner=getpid();int result=0;
 if(!owner(s)||!scopes||!stage||!entries||!entries[0]||!entries[1]||!entries[2]||!admit||!upstream||!pin||timeout<250||timeout>15000)goto done;
 uint8_t copied_scopes[3][32];memcpy(copied_scopes,scopes,sizeof(copied_scopes));
 int (*const copied_entries[3])(void *)={entries[0],entries[1],entries[2]};
 int (*const copied_stage)(unsigned,void *)=stage;
 int (*const copied_admit)(const struct imortal_provider_child [3],void *)=admit;
 const struct imortal_receiver_group_guardian copied_upstream=*upstream;
 const struct imortal_receiver_cgroup_pin copied_pin=*pin;
 if(!imortal_receiver_guardian_adapter_init(&s->adapter,&copied_upstream,directory,&copied_pin,&s->kernel)||!owner(s))goto done;
 result=imortal_provider_staged_group_run(&s->group,timeout,(const uint8_t (*)[32])copied_scopes,copied_stage,copied_entries,copied_admit,context,&s->kernel);
done:s->busy=0;return result;
}
int imortal_receiver_staged_guardian_v2_observe(struct imortal_receiver_staged_guardian_v2 *s){return owner(s)&&!s->busy?imortal_provider_staged_group_observe(&s->group):0;}
