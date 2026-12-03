#define _GNU_SOURCE
#include "control_bootstrap_input_v2.h"
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include "runtime_guard.h"
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
static unsigned attempted;
static int nonzero(const uint8_t *p){unsigned n=0;for(unsigned i=0;i<32;i++)n|=p[i];return n!=0;}
static int fresh(const struct timespec *start,struct timespec *last,unsigned milliseconds){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<start->tv_sec||now.tv_sec<last->tv_sec||(now.tv_sec==last->tv_sec&&now.tv_nsec<last->tv_nsec))return 0;
 time_t seconds=now.tv_sec-start->tv_sec;long nanos=now.tv_nsec-start->tv_nsec;if(nanos<0){seconds--;nanos+=1000000000;}
 if(seconds<0||seconds>15||(uint64_t)seconds*1000+(unsigned long)nanos/1000000>=milliseconds)return 0;
 *last=now;return 1;
}
static int file(const struct stat *expected){
 struct stat st;int flags=fcntl(9,F_GETFD),seals=fcntl(9,F_GET_SEALS);int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
 if(flags<0||(flags&FD_CLOEXEC)||seals<0||(seals&required)!=required||fstat(9,&st)||!S_ISREG(st.st_mode)||st.st_nlink||st.st_uid!=geteuid()||st.st_gid!=getegid()||st.st_size!=2528)return 0;
 return !expected||(st.st_dev==expected->st_dev&&st.st_ino==expected->st_ino&&st.st_size==expected->st_size&&st.st_uid==expected->st_uid);
}
static int channels(const struct imortal_control_bootstrap_v2 *config,int cloexec){
 const int inventory[]={3,4,5,6,7,9,10};
 if(imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,7))return 0;
 for(unsigned i=0;i<6;i++){
  int fd=i<5?(int)i+3:10,flags=fcntl(fd,F_GETFD),mode=fcntl(fd,F_GETFL),type=0,pass=0;
  const struct imortal_receiver_result_channel *p=i<5?&config->base.channels[i]:NULL;const struct imortal_control_authority_channel *a=&config->descriptors.authority;
  int expected_type=i<5&&(i==2||i==3)&&config->base.service_kinds[i-2]==IMORTAL_CONTROL_STREAM?SOCK_STREAM:SOCK_SEQPACKET;
  unsigned pid=i<5?(unsigned)p->creator_pid:a->creator_pid,uid=i<5?p->creator_uid:a->creator_uid,gid=i<5?p->creator_gid:a->creator_gid;
  uint64_t device=i<5?p->device:a->device,inode=i<5?p->inode:a->inode;
  struct stat st;struct ucred creator;struct sockaddr_un peer={0};socklen_t n=sizeof(type),m=sizeof(pass),k=sizeof(creator),length=sizeof(peer);
  if(flags<0||!!(flags&FD_CLOEXEC)!=cloexec||mode<0||(mode&O_ACCMODE)!=O_RDWR||fstat(fd,&st)||!S_ISSOCK(st.st_mode)||st.st_uid!=uid||st.st_gid!=gid||
   (uint64_t)st.st_dev!=device||(uint64_t)st.st_ino!=inode||getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n)||n!=sizeof(type)||type!=expected_type||
   (type==SOCK_SEQPACKET&&(getsockopt(fd,SOL_SOCKET,SO_PASSCRED,&pass,&m)||m!=sizeof(pass)||pass!=1))||
   getpeername(fd,(struct sockaddr *)&peer,&length)||peer.sun_family!=AF_UNIX||getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&creator,&k)||k!=sizeof(creator)||creator.pid!=(pid_t)pid||creator.uid!=uid||creator.gid!=gid)return 0;
  if(i==5){
   if(pid==(unsigned)getpid()||!(mode&O_NONBLOCK))return 0;
   const int options[]={SO_RCVTIMEO,SO_SNDTIMEO};for(unsigned j=0;j<2;j++){struct timeval t={0};socklen_t size=sizeof(t);if(getsockopt(10,SOL_SOCKET,options[j],&t,&size)||size!=sizeof(t)||t.tv_sec<0||t.tv_sec>5||t.tv_usec<0||t.tv_usec>=1000000||(uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_usec!=(uint64_t)a->timeout_ms*1000)return 0;}
  }
 }
 return 1;
}
static int basic(void){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};return prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
int imortal_control_bootstrap_input_v2(const uint8_t expected_hash[32],const uint8_t expected_policy[32],
 imortal_control_configuration_v2_current current,void *context,struct imortal_control_bootstrap_v2 *out){
 if(out)memset(out,0,sizeof(*out));
 if(attempted||syscall(SYS_gettid)!=getpid())return 0;
 attempted=1;int valid=0;struct stat identity;struct timespec started,last;
 struct imortal_control_bootstrap_v2 decoded={0};uint8_t data[2528],digest[32],hash[32],policy[32];
 if(!basic()||geteuid()==0||getuid()!=geteuid()||getgid()!=getegid()||imortal_runtime_guard_owner()==0||
  !out||!expected_hash||!expected_policy||!current||!nonzero(expected_hash)||!nonzero(expected_policy)||clock_gettime(CLOCK_MONOTONIC,&started))goto done;
 last=started;
 memcpy(hash,expected_hash,32);memcpy(policy,expected_policy,32);
 if(!file(NULL)||fstat(9,&identity)||pread(9,data,sizeof(data),0)!=(ssize_t)sizeof(data)||!file(&identity)||
  !SHA256(data,sizeof(data),digest)||CRYPTO_memcmp(hash,digest,32)||!fresh(&started,&last,15000)||
  !imortal_control_bootstrap_v2_decode(data,sizeof(data),&decoded)||memcmp(policy,decoded.base.policy_binding,32)||
  !channels(&decoded,0)||!fresh(&started,&last,decoded.base.startup_ms)||current(decoded,digest,context)!=1||CRYPTO_memcmp(hash,digest,32)||
  !file(&identity)||!channels(&decoded,0)||!fresh(&started,&last,decoded.base.startup_ms))goto done;
 const int retained[]={3,4,5,6,7,10};for(unsigned i=0;i<6;i++)if(fcntl(retained[i],F_SETFD,FD_CLOEXEC))goto done;
 if(!channels(&decoded,1)||current(decoded,digest,context)!=1||CRYPTO_memcmp(hash,digest,32)||!file(&identity)||!channels(&decoded,1)||!fresh(&started,&last,decoded.base.startup_ms))goto done;
 valid=1;
done:if(close(9))valid=0;if(valid)*out=decoded;return valid;
}
