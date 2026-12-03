#define _GNU_SOURCE
#include "receiver_namespace_bundle_v1.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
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
static int ns(int fd,int type,uint64_t inode,struct stat *out){struct statfs fs;int mode=fcntl(fd,F_GETFL);return fd>=3&&fcntl(fd,F_GETFD)==FD_CLOEXEC&&mode>=0&&(mode&O_ACCMODE)==O_RDONLY&&!(mode&O_PATH)&&!fstat(fd,out)&&S_ISREG(out->st_mode)&&(!inode||(uint64_t)out->st_ino==inode)&&!fstatfs(fd,&fs)&&fs.f_type==NSFS_MAGIC&&ioctl(fd,NS_GET_NSTYPE)==type;}
static int temporary_ns(int fd,const struct stat *expected){if(fd<0)return 0;struct stat st;int ok=ns(fd,CLONE_NEWUSER,expected->st_ino,&st)&&st.st_dev==expected->st_dev;if(close(fd))ok=0;return ok;}
static int root(int fd,const struct imortal_receiver_root_policy *p,struct stat *out){struct statvfs v;int mode=fcntl(fd,F_GETFL);return fd>=3&&fcntl(fd,F_GETFD)==FD_CLOEXEC&&mode>=0&&(mode&O_PATH)&&!fstat(fd,out)&&S_ISDIR(out->st_mode)&&(uint64_t)out->st_dev==p->root_device&&(uint64_t)out->st_ino==p->root_inode&&!fstatvfs(fd,&v)&&(v.f_flag&ST_RDONLY);}
int imortal_receiver_namespace_bundle_v1_check(unsigned role,const struct imortal_receiver_root_policy *input){
 if(!input||role<1||role>3||!basic())return 0;
 const struct imortal_receiver_root_policy p=*input;
 if(p.role!=role||p.uid!=getuid()||p.gid!=getgid()||!p.root_device||!p.root_inode)return 0;
 for(unsigned i=0;i<6;i++)if(!p.namespace_inode[i])return 0;
 int base=40+(int)role*10;struct stat ids[6];if(!root(base,&p,ids))return 0;
 const int types[]={CLONE_NEWUSER,CLONE_NEWNS,CLONE_NEWNET,CLONE_NEWIPC,CLONE_NEWUTS};const unsigned indices[]={3,0,1,4,5};
 for(unsigned i=0;i<5;i++)if(!ns(base+1+(int)i,types[i],p.namespace_inode[indices[i]],ids+1+i))return 0;
 for(unsigned i=0;i<6;i++)for(unsigned j=0;j<i;j++)if(ids[i].st_dev==ids[j].st_dev&&ids[i].st_ino==ids[j].st_ino)return 0;
 unsigned uid=0;if(ioctl(base+1,NS_GET_OWNER_UID,&uid)||uid!=getuid())return 0;
 int current=open("/proc/self/ns/user",O_RDONLY|O_CLOEXEC);if(current<0)return 0;struct stat current_user;
 int ok=ns(current,CLONE_NEWUSER,0,&current_user);if(close(current))ok=0;if(!ok||!temporary_ns(ioctl(base+1,NS_GET_PARENT),&current_user))return 0;
 for(unsigned i=2;i<6;i++)if(!temporary_ns(ioctl(base+(int)i,NS_GET_USERNS),ids+1))return 0;
 current=open("/proc/self/ns/pid",O_RDONLY|O_CLOEXEC);if(current<0)return 0;struct stat pid;
 ok=ns(current,CLONE_NEWPID,p.namespace_inode[2],&pid);if(close(current))ok=0;if(!ok)return 0;
 struct stat after;if(!root(base,&p,&after))return 0;
 for(unsigned i=0;i<5;i++)if(!ns(base+1+(int)i,types[i],p.namespace_inode[indices[i]],&after)||after.st_dev!=ids[1+i].st_dev)return 0;
 return basic();
}
