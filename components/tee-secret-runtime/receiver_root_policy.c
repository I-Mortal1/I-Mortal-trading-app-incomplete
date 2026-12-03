#define _GNU_SOURCE
#include "receiver_root_policy.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
static int directory(const char *path,int readonly,long magic){
 int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return 0;
 struct statvfs flags;struct statfs fs;
 int ok=!fstatvfs(fd,&flags)&&(!readonly||(flags.f_flag&ST_RDONLY))&&
  !fstatfs(fd,&fs)&&(!magic||fs.f_type==magic);if(close(fd))ok=0;return ok;
}
static int capabilities(void){
 struct __user_cap_header_struct header={.version=_LINUX_CAPABILITY_VERSION_3,.pid=0};
 struct __user_cap_data_struct data[2]={{0}};
 if(syscall(SYS_capget,&header,data)||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return 0;
 for(unsigned i=0;i<2;i++)if(data[i].effective||data[i].permitted||data[i].inheritable)return 0;
 for(unsigned i=0;i<=CAP_LAST_CAP;i++)if(prctl(PR_CAPBSET_READ,i,0,0,0)!=0||prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_IS_SET,i,0,0)!=0)return 0;
 return 1;
}
static int fixed_identity(unsigned uid,unsigned gid){
 uid_t real_uid,effective_uid,saved_uid;gid_t real_gid,effective_gid,saved_gid,groups[2];
 if(!uid||!gid||getresuid(&real_uid,&effective_uid,&saved_uid)||
    getresgid(&real_gid,&effective_gid,&saved_gid)||real_uid!=uid||effective_uid!=uid||
    saved_uid!=uid||real_gid!=gid||effective_gid!=gid||saved_gid!=gid)return 0;
 /* Dedicated runtime identity: no retained privilege through extra groups.
  * More than two groups makes getgroups fail; two groups is also rejected. */
 int count=getgroups(2,groups);
 return count==0||(count==1&&groups[0]==gid);
}
int imortal_receiver_root_policy_check(const struct imortal_receiver_root_policy *input){
 if(!input)return 0;
 const struct imortal_receiver_root_policy p=*input;
 if(!p.uid||!p.gid||getuid()!=p.uid||geteuid()!=p.uid||getgid()!=p.gid||getegid()!=p.gid||
  !p.root_device||!p.root_inode||(p.role!=IMORTAL_ROOT_NODE&&p.role!=IMORTAL_ROOT_PRINCIPAL)||
  !fixed_identity(p.uid,p.gid)||!capabilities())return 0;
 struct stat root,cwd;if(lstat("/",&root)||stat(".",&cwd)||cwd.st_dev!=root.st_dev||cwd.st_ino!=root.st_ino||!S_ISDIR(root.st_mode)||(uint64_t)root.st_dev!=p.root_device||(uint64_t)root.st_ino!=p.root_inode||!directory("/",1,0))return 0;
 const char *required[]={"/opt","/lib","/lib64","/etc"};
 for(unsigned i=0;i<4;i++)if(!directory(required[i],1,0))return 0;
 if(p.role==IMORTAL_ROOT_NODE&&!directory("/usr",1,0))return 0;
 if(!directory("/proc",0,0x9fa0)||!directory("/dev",0,0x01021994)||!directory("/tmp",0,0x01021994)||!directory("/state",0,0x01021994))return 0;
 const char *names[]={"/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/pid","/proc/self/ns/user","/proc/self/ns/ipc","/proc/self/ns/uts"};
 for(unsigned i=0;i<6;i++){
  struct stat st;struct statfs fs;int fd=open(names[i],O_RDONLY|O_CLOEXEC);
  if(fd<0)return 0;
  int ok=p.namespace_inode[i]&&!fstat(fd,&st)&&(uint64_t)st.st_ino==p.namespace_inode[i]&&!fstatfs(fd,&fs)&&fs.f_type==0x6e736673;
  if(close(fd)||!ok)return 0;
 }
 DIR *entries=opendir("/");if(!entries)return 0;
 unsigned found=0,count=0;int ok=0;
 for(;;){
  errno=0;struct dirent *entry=readdir(entries);if(!entry){ok=!errno;break;}
  if(++count>32)break;
  const char *n=entry->d_name;if(!strcmp(n,".")||!strcmp(n,".."))continue;
  const char *allowed[]={"opt","lib","lib64","etc","proc","dev","tmp","state","usr"};unsigned i;
  for(i=0;i<9;i++)if(!strcmp(n,allowed[i]))break;
  if(i==9||(i==8&&p.role!=IMORTAL_ROOT_NODE)||(found&(1U<<i)))break;
  found|=1U<<i;
 }
 if(closedir(entries))ok=0;
 return ok&&found==(p.role==IMORTAL_ROOT_NODE?511U:255U)&&fixed_identity(p.uid,p.gid)&&capabilities();
}
