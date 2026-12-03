#define _GNU_SOURCE
#include "control_authority_channel.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <poll.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
static int basic(void){
 struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3,.pid=0};struct __user_cap_data_struct d[2]={{0}};
 return getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&syscall(SYS_gettid)==getpid()&&
  imortal_runtime_guard_owner()!=0&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&
  !d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;
}
static int timeout(int option,unsigned expected){
 struct timeval t={0};socklen_t n=sizeof(t);
 return !getsockopt(10,SOL_SOCKET,option,&t,&n)&&n==sizeof(t)&&t.tv_sec>=0&&t.tv_sec<=5&&t.tv_usec>=0&&t.tv_usec<1000000&&
  (uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_usec==(uint64_t)expected*1000;
}
static int snapshot(const struct imortal_control_authority_channel *p,struct stat *st){
 int flags=fcntl(10,F_GETFD),mode=fcntl(10,F_GETFL),type=0,pass=0;struct ucred creator;struct sockaddr_un peer={0};
 socklen_t n=sizeof(type),m=sizeof(pass),k=sizeof(creator),a=sizeof(peer);struct pollfd activity={.fd=10,.events=POLLIN|POLLRDHUP};
 return basic()&&flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDWR&&(mode&O_NONBLOCK)&&
  !fstat(10,st)&&S_ISSOCK(st->st_mode)&&(uint64_t)st->st_dev==p->device&&(uint64_t)st->st_ino==p->inode&&
  st->st_uid==p->creator_uid&&st->st_gid==p->creator_gid&&
  !getsockopt(10,SOL_SOCKET,SO_TYPE,&type,&n)&&n==sizeof(type)&&type==SOCK_SEQPACKET&&
  !getsockopt(10,SOL_SOCKET,SO_PASSCRED,&pass,&m)&&m==sizeof(pass)&&pass==1&&
  !getsockopt(10,SOL_SOCKET,SO_PEERCRED,&creator,&k)&&k==sizeof(creator)&&
  creator.pid==(pid_t)p->creator_pid&&creator.uid==p->creator_uid&&creator.gid==p->creator_gid&&
  !getpeername(10,(struct sockaddr *)&peer,&a)&&peer.sun_family==AF_UNIX&&
  timeout(SO_RCVTIMEO,p->timeout_ms)&&timeout(SO_SNDTIMEO,p->timeout_ms)&&
  poll(&activity,1,0)>=0&&!(activity.revents&(POLLHUP|POLLRDHUP|POLLERR|POLLNVAL));
}
int imortal_control_authority_channel_check(const struct imortal_control_authority_channel *input){
 if(!input)return 0;
 const struct imortal_control_authority_channel p=*input;unsigned binding=0;
 for(unsigned i=0;i<32;i++)binding|=p.scope_binding[i];
 if(p.version!=2||p.role!=1||p.timeout_ms<250||p.timeout_ms>5000||!p.creator_pid||p.creator_pid>INT_MAX||p.creator_pid==(unsigned)getpid()||!p.creator_uid||!p.creator_gid||!p.device||!p.inode||!binding)return 0;
 struct stat a,b;if(!snapshot(&p,&a)||!snapshot(&p,&b))return 0;
 return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid;
}
