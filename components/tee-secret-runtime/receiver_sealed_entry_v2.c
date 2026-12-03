#define _GNU_SOURCE
#include "receiver_sealed_entry_v2.h"
#include "receiver_exec.h"
#include "principal_exec.h"
#include "control_exec_v2.h"
#include "runtime_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
static _Atomic unsigned attempted;
static const int slots[15]={20,21,22,23,30,31,32,33,40,41,42,43,44,45,46};
static int basic(void){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};return getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&syscall(SYS_gettid)==getpid()&&imortal_runtime_guard_owner()!=0&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
static int connected(int fd,int strict){struct sockaddr_un peer={0};socklen_t n=sizeof(peer),k=sizeof(int);int type=0,pass=0;struct pollfd p={.fd=fd,.events=POLLIN|POLLRDHUP};return poll(&p,1,0)>=0&&!(p.revents&(POLLERR|POLLHUP|POLLNVAL|POLLRDHUP))&&!getpeername(fd,(struct sockaddr *)&peer,&n)&&peer.sun_family==AF_UNIX&&!getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&k)&&k==sizeof(type)&&(type==SOCK_SEQPACKET||(!strict&&type==SOCK_STREAM))&&(type!=SOCK_SEQPACKET||(!getsockopt(fd,SOL_SOCKET,SO_PASSCRED,&pass,&k)&&k==sizeof(pass)&&pass==1));}
static int authority(void){
 int flags=fcntl(10,F_GETFD),mode=fcntl(10,F_GETFL);if(flags!=0||mode<0||!(mode&O_NONBLOCK)||!connected(10,1))return 0;
 const int options[]={SO_RCVTIMEO,SO_SNDTIMEO};uint64_t first=0;
 for(unsigned i=0;i<2;i++){struct timeval t={0};socklen_t n=sizeof(t);if(getsockopt(10,SOL_SOCKET,options[i],&t,&n)||n!=sizeof(t)||t.tv_sec<0||t.tv_sec>5||t.tv_usec<0||t.tv_usec>=1000000||t.tv_usec%1000)return 0;uint64_t us=(uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_usec;if(us<250000||us>5000000||(i&&us!=first))return 0;first=us;}
 return 1;
}
static int plans_valid(const struct imortal_receiver_sealed_plan_v2 p[3]){
 for(unsigned i=0;i<3;i++){
  if(p[i].root.role!=i+1||p[i].root.uid!=getuid()||p[i].root.gid!=getgid()||!p[i].root.root_device||!p[i].root.root_inode)return 0;
  for(unsigned n=0;n<6;n++)if(!p[i].root.namespace_inode[n])return 0;
  for(unsigned k=0;k<2;k++){const uint8_t *v=k?p[i].bootstrap_sha256:p[i].executable_sha256;unsigned nonzero=0;for(unsigned b=0;b<32;b++)nonzero|=v[b];if(!nonzero)return 0;
   for(unsigned j=0;j<i*2+k;j++){const uint8_t *other=j%2?p[j/2].bootstrap_sha256:p[j/2].executable_sha256;if(!memcmp(v,other,32))return 0;}}
 }
 return 1;
}
static int sources_valid(unsigned role){
 int inventory[16];memcpy(inventory,slots,sizeof(slots));if(role==2)inventory[15]=10;
 if(!basic()||imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,role==2?16:15))return 0;
 if(role==2){if(!authority())return 0;}else{errno=0;if(fcntl(10,F_GETFD)!=-1||errno!=EBADF)return 0;}
 struct stat ids[16];unsigned count=role==2?16:15;
 for(unsigned i=0;i<count;i++){
  int fd=inventory[i];if(fstat(fd,&ids[i])||ids[i].st_uid!=getuid())return 0;
  for(unsigned j=0;j<i;j++)if(ids[i].st_dev==ids[j].st_dev&&ids[i].st_ino==ids[j].st_ino)return 0;
  if(i==15)continue;
  int flags=fcntl(fd,F_GETFD),mode=fcntl(fd,F_GETFL);if(flags<0||!(flags&FD_CLOEXEC)||mode<0)return 0;
  int file=i==0||i==1||i==4||i==5||i==13||i==14;
  if(file){int seals=fcntl(fd,F_GET_SEALS),required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;off_t limit=(i==0||i==4||i==13)?128*1024*1024:128*1024;if(!S_ISREG(ids[i].st_mode)||ids[i].st_nlink||ids[i].st_size<1||ids[i].st_size>limit||seals<0||(seals&required)!=required||(i==14&&ids[i].st_size!=2528))return 0;}
  else if((mode&O_ACCMODE)!=O_RDWR||!S_ISSOCK(ids[i].st_mode)||!connected(fd,i==6||i==7||i==8||i==9||i==12))return 0;
  if((i==2||i==3)){int type=0;socklen_t n=sizeof(type);if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n)||type!=SOCK_STREAM)return 0;}
 }
 return basic();
}
static int enter(unsigned role,const void *context){
 if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)||!context)return 0;
 struct imortal_receiver_sealed_plan_v2 plans[3];memcpy(plans,context,sizeof(plans));
 if(!plans_valid(plans)||!sources_valid(role))return 0;
 const unsigned start=role==0?0:role==1?4:8,count=role==2?7:4;unsigned mapped=0;
 for(unsigned i=0;i<count;i++){int target=(int)i+3,flags=((role<2&&i==0)||(role==2&&i==5))?O_CLOEXEC:0;if(dup3(slots[start+i],target,flags)!=target)goto failed;mapped++;}
 for(unsigned i=0;i<15;i++)if(close(slots[i]))goto failed;
 {const int final[]={3,4,5,6,7,8,9,10};if(imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(final,role==2?8:4))goto failed;}
 if(role==0)(void)imortal_receiver_isolated_node_exec(&plans[0].root,plans[0].executable_sha256,plans[0].bootstrap_sha256);
 else if(role==1)(void)imortal_principal_exec(&plans[1].root,plans[1].executable_sha256,plans[1].bootstrap_sha256);
 else (void)imortal_control_exec_v2(&plans[2].root,plans[2].executable_sha256,plans[2].bootstrap_sha256);
failed:
 for(unsigned i=0;i<mapped;i++)(void)close((int)i+3);
 for(unsigned i=0;i<15;i++)if(fcntl(slots[i],F_GETFD)>=0)(void)close(slots[i]);
 return 0;
}
int imortal_receiver_sealed_node_v2(void *p){return enter(0,p);}
int imortal_receiver_sealed_principal_v2(void *p){return enter(1,p);}
int imortal_receiver_sealed_control_v2(void *p){return enter(2,p);}
