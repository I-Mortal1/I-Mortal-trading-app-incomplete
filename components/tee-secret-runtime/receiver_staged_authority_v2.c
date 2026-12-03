#define _GNU_SOURCE
#include "receiver_staged_authority_v2.h"
#include "runtime_guard.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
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
static int aliases(const struct imortal_control_authority_channel *p,int present){
 DIR *d=opendir("/proc/self/fd");if(!d)return 0;struct statfs fs;unsigned entries=0,count=0;int valid=0;
 if(fstatfs(dirfd(d),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 for(;;){errno=0;struct dirent *entry=readdir(d);if(!entry){valid=!errno&&count==(unsigned)present;break;}if(++entries>4096)break;if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
  const char *name=entry->d_name;for(unsigned i=0;name[i];i++)if(name[i]<'0'||name[i]>'9')goto done;
  char *end=NULL;errno=0;unsigned long n=strtoul(name,&end,10);if(errno||!end||*end||n>INT_MAX)break;int fd=(int)n;if(fd==dirfd(d))continue;struct stat st;if(fstat(fd,&st))break;
  if((uint64_t)st.st_dev==p->device&&(uint64_t)st.st_ino==p->inode){if(!S_ISSOCK(st.st_mode)||fd!=10||!present)break;count++;}
 }
done:if(closedir(d))valid=0;return valid;
}
static int owner(const struct imortal_receiver_staged_authority_v2 *s){return s&&s->used&&s->owner==getpid()&&basic()&&imortal_runtime_guard_owner()!=0;}
int imortal_receiver_staged_authority_v2_prepare(struct imortal_receiver_staged_authority_v2 *s,unsigned role,const struct imortal_control_authority_channel *pin){
 if(!s||s->used)return 0;
 s->used=1;s->owner=getpid();s->role=role;
 if(!pin||role<1||role>3||!owner(s))return 0;
 s->pin=*pin;
 if(!imortal_control_authority_channel_check(&s->pin)||!aliases(&s->pin,1))return 0;
 if(role<3){if(close(10)||!aliases(&s->pin,0))return 0;errno=0;if(fcntl(10,F_GETFD)!=-1||errno!=EBADF)return 0;}
 s->prepared=1;return 1;
}
int imortal_receiver_staged_authority_v2_check(const struct imortal_receiver_staged_authority_v2 *s){
 if(!owner(s)||!s->prepared||s->finished||s->role<1||s->role>3)return 0;
 if(s->role<3){errno=0;return fcntl(10,F_GETFD)==-1&&errno==EBADF&&aliases(&s->pin,0);}
 return imortal_control_authority_channel_check(&s->pin)&&aliases(&s->pin,1);
}
int imortal_receiver_staged_authority_v2_finish(struct imortal_receiver_staged_authority_v2 *s){
 if(!owner(s)||!s->prepared||s->finished)return 0;
 int valid=imortal_receiver_staged_authority_v2_check(s);s->finished=1;
 if(!valid)return 0;
 if(s->role<3)return 1;
 if(fcntl(10,F_SETFD,0))return 0;
 struct stat st;
 return fcntl(10,F_GETFD)==0&&!fstat(10,&st)&&(uint64_t)st.st_dev==s->pin.device&&(uint64_t)st.st_ino==s->pin.inode&&aliases(&s->pin,1)&&owner(s);
}
