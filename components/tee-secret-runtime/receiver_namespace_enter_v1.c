#define _GNU_SOURCE
#include "receiver_namespace_enter_v1.h"
#include "receiver_namespace_bundle_v1.h"
#include "runtime_guard.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <unistd.h>
static _Atomic unsigned attempted;
static const int slots[18]={50,51,52,53,54,55,60,61,62,63,64,65,70,71,72,73,74,75};
static const int source[15]={20,21,22,23,30,31,32,33,40,41,42,43,44,45,46};
static int optional_bundle(int fd,unsigned position,struct stat *out){
 if(fcntl(fd,F_GETFD)!=FD_CLOEXEC||fstat(fd,out))return 0;
 int mode=fcntl(fd,F_GETFL);if(mode<0)return 0;
 if(!position){struct statvfs v;return (mode&O_PATH)&&S_ISDIR(out->st_mode)&&!fstatvfs(fd,&v)&&(v.f_flag&ST_RDONLY);}
 const int types[]={CLONE_NEWUSER,CLONE_NEWNS,CLONE_NEWNET,CLONE_NEWIPC,CLONE_NEWUTS};struct statfs fs;
 return !(mode&O_PATH)&&(mode&O_ACCMODE)==O_RDONLY&&S_ISREG(out->st_mode)&&!fstatfs(fd,&fs)&&fs.f_type==NSFS_MAGIC&&ioctl(fd,NS_GET_NSTYPE)==types[position-1];
}
static int private_socket(int fd,pid_t parent,unsigned uid,unsigned gid){
 int kind=0,mode=fcntl(fd,F_GETFL);struct ucred peer;struct sockaddr_un address={0};socklen_t n=sizeof(kind),k=sizeof(peer),a=sizeof(address);
 return mode>=0&&(mode&O_ACCMODE)==O_RDWR&&(mode&O_NONBLOCK)&&!getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&n)&&n==sizeof(kind)&&kind==SOCK_SEQPACKET&&!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&k)&&k==sizeof(peer)&&peer.pid==parent&&peer.uid==uid&&peer.gid==gid&&!getpeername(fd,(struct sockaddr *)&address,&a)&&address.sun_family==AF_UNIX;
}
static int inventory(unsigned role,const struct stat ids[18],const unsigned present[18],pid_t parent){
 DIR *directory=opendir("/proc/self/fd");if(!directory)return 0;
 struct statfs fs;unsigned seen=0,barriers=0,sockets=0;int valid=0;
 if(fstatfs(dirfd(directory),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 for(;;){errno=0;struct dirent *entry=readdir(directory);if(!entry){valid=!errno&&barriers==1&&sockets==1;break;}if(++seen>256)break;if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
  char *end=NULL;errno=0;unsigned long number=strtoul(entry->d_name,&end,10);if(errno||!end||end==entry->d_name||*end||number>INT_MAX)break;
  int fd=(int)number;if(fd==dirfd(directory))continue;struct stat st;if(fstat(fd,&st))break;
  int listed=0;for(unsigned i=0;i<18;i++){if(present[i]&&st.st_dev==ids[i].st_dev&&st.st_ino==ids[i].st_ino&&fd!=slots[i]){int fixed=0;for(unsigned j=0;j<18;j++)if(fd==slots[j]&&present[j])fixed=1;if(!fixed)goto done;}if(fd==slots[i]&&present[i])listed=1;}
  if(listed||fd<3)continue;
  if(fcntl(fd,F_GETFD)!=FD_CLOEXEC)break;
  if(fd==10){if(role!=3||!S_ISSOCK(st.st_mode))break;continue;}
  for(unsigned i=0;i<15;i++)if(fd==source[i])listed=1;
  if(listed)continue;
  int mode=fcntl(fd,F_GETFL);if(mode<0)break;
  if(S_ISFIFO(st.st_mode)&&(mode&O_ACCMODE)==O_RDONLY&&!(mode&O_NONBLOCK)&&st.st_uid==getuid()){if(++barriers!=1)break;}
  else if(S_ISSOCK(st.st_mode)&&private_socket(fd,parent,getuid(),getgid())){if(++sockets!=1)break;}
  else break;
 }
done:if(closedir(directory))valid=0;return valid;
}
static int drop(void){
 for(unsigned cap=0;cap<=CAP_LAST_CAP;cap++)if(prctl(PR_CAPBSET_DROP,cap,0,0,0))return 0;
 if(prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0))return 0;
 struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};
 return !syscall(SYS_capset,&h,d);
}
static int current(const struct imortal_receiver_root_policy *p,pid_t parent){
 if(getppid()!=parent||getuid()!=p->uid||geteuid()!=p->uid||getgid()!=p->gid||getegid()!=p->gid||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||imortal_runtime_guard_null_standard_streams())return 0;
 struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};if(syscall(SYS_capget,&h,d)||d[0].effective||d[0].permitted||d[0].inheritable||d[1].effective||d[1].permitted||d[1].inheritable)return 0;
 for(unsigned cap=0;cap<=CAP_LAST_CAP;cap++)if(prctl(PR_CAPBSET_READ,cap,0,0,0)!=0||prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_IS_SET,cap,0,0)!=0)return 0;
 int death=0;if(prctl(PR_GET_PDEATHSIG,&death)||death!=SIGKILL)return 0;
 struct stat root,cwd;struct statvfs flags;if(lstat("/",&root)||stat(".",&cwd)||root.st_dev!=cwd.st_dev||root.st_ino!=cwd.st_ino||(uint64_t)root.st_dev!=p->root_device||(uint64_t)root.st_ino!=p->root_inode||statvfs("/",&flags)||!(flags.f_flag&ST_RDONLY))return 0;
 const char *paths[]={"/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/pid","/proc/self/ns/user","/proc/self/ns/ipc","/proc/self/ns/uts"};
 for(unsigned i=0;i<6;i++){struct stat st;struct statfs fs;int fd=open(paths[i],O_RDONLY|O_CLOEXEC);if(fd<0)return 0;int ok=!fstat(fd,&st)&&(uint64_t)st.st_ino==p->namespace_inode[i]&&!fstatfs(fd,&fs)&&fs.f_type==NSFS_MAGIC;if(close(fd)||!ok)return 0;}
 for(unsigned i=0;i<18;i++){errno=0;if(fcntl(slots[i],F_GETFD)!=-1||errno!=EBADF)return 0;}
 return 1;
}
int imortal_receiver_namespace_enter_v1(unsigned role,const struct imortal_receiver_root_policy *input){
 if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)||!input)return 0;
 const struct imortal_receiver_root_policy p=*input;
 if(!imortal_receiver_namespace_bundle_v1_check(role,&p)||imortal_runtime_guard_owner()==0||imortal_runtime_guard_null_standard_streams())return 0;
 pid_t parent=getppid();struct stat ids[18];unsigned present[18]={0};
 for(unsigned i=0;i<18;i++){errno=0;int flags=fcntl(slots[i],F_GETFD);if(flags<0){if(errno!=EBADF)return 0;continue;}if(!optional_bundle(slots[i],i%6,ids+i))return 0;present[i]=1;}
 if(!inventory(role,ids,present,parent))return 0;
 int base=40+(int)role*10;
 for(unsigned i=0;i<18;i++)if(present[i]&&(slots[i]<base||slots[i]>base+5))if(close(slots[i]))return 0;
 if(setns(base+1,CLONE_NEWUSER))return 0;
 /* No return on any subsequent failure: a partially changed child is retired. */
 const int positions[]={3,4,5,2},types[]={CLONE_NEWNET,CLONE_NEWIPC,CLONE_NEWUTS,CLONE_NEWNS};
 for(unsigned i=0;i<4;i++)if(setns(base+positions[i],types[i]))_exit(126);
 if(fchdir(base)||chroot(".")||chdir("/"))_exit(126);
 for(int fd=base;fd<=base+5;fd++)if(close(fd))_exit(126);
 if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||!drop()||!current(&p,parent))_exit(126);
 return 1;
}
