#define _GNU_SOURCE
#include "control_descriptor_v2.h"
#include "control_authority_guarded.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
static int nonzero(const unsigned char p[32]){unsigned v=0;for(unsigned i=0;i<32;i++)v|=p[i];return v!=0;}
static int socket_metadata(int fd,int expected_type,unsigned pid,unsigned uid,unsigned gid,uint64_t device,uint64_t inode,struct stat *st){
 int flags=fcntl(fd,F_GETFD),mode=fcntl(fd,F_GETFL),type=0,pass=0;struct ucred creator;struct sockaddr_un address={0};socklen_t n=sizeof(type),m=sizeof(pass),k=sizeof(creator),a=sizeof(address);
 return flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDWR&&!fstat(fd,st)&&S_ISSOCK(st->st_mode)&&
  (uint64_t)st->st_dev==device&&(uint64_t)st->st_ino==inode&&st->st_uid==uid&&st->st_gid==gid&&
  !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n)&&n==sizeof(type)&&type==expected_type&&
  (type!=SOCK_SEQPACKET||(!getsockopt(fd,SOL_SOCKET,SO_PASSCRED,&pass,&m)&&m==sizeof(pass)&&pass==1))&&
  !getsockname(fd,(struct sockaddr *)&address,&a)&&address.sun_family==AF_UNIX&&
  !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&creator,&k)&&k==sizeof(creator)&&creator.pid==(pid_t)pid&&creator.uid==uid&&creator.gid==gid;
}
static int timeout(int option,unsigned expected){
 struct timeval t={0};socklen_t n=sizeof(t);
 return !getsockopt(10,SOL_SOCKET,option,&t,&n)&&n==sizeof(t)&&t.tv_sec>=0&&t.tv_sec<=5&&t.tv_usec>=0&&t.tv_usec<1000000&&
  (uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_usec==(uint64_t)expected*1000;
}
static int snapshot(const struct imortal_control_descriptor_v2 *p,struct stat st[5]){
 const int allowed[]={3,4,5,6,10};
 if(!imortal_control_authority_guarded_metadata_ready()||imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(allowed,5))return 0;
 for(unsigned i=0;i<4;i++){
  const struct imortal_receiver_result_channel *c=&p->existing[i];int kind=i<2?SOCK_SEQPACKET:p->services[i-2]==IMORTAL_CONTROL_STREAM?SOCK_STREAM:SOCK_SEQPACKET;
  if(c->version!=1||c->creator_pid<=0||c->actor_pid<=0||c->actor_pid==getpid()||!c->creator_uid||!c->creator_gid||!c->actor_uid||!c->actor_gid||!c->device||!c->inode||!nonzero(c->binding)||
   !socket_metadata((int)i+3,kind,(unsigned)c->creator_pid,c->creator_uid,c->creator_gid,c->device,c->inode,&st[i]))return 0;
 }
 const struct imortal_control_authority_channel *a=&p->authority;int mode=fcntl(10,F_GETFL);
 if(a->version!=2||a->role!=1||a->timeout_ms<250||a->timeout_ms>5000||!a->creator_pid||a->creator_pid>INT_MAX||a->creator_pid==(unsigned)getpid()||!a->creator_uid||!a->creator_gid||!a->device||!a->inode||!nonzero(a->scope_binding)||
  mode<0||!(mode&O_NONBLOCK)||!socket_metadata(10,SOCK_SEQPACKET,a->creator_pid,a->creator_uid,a->creator_gid,a->device,a->inode,&st[4])||!timeout(SO_RCVTIMEO,a->timeout_ms)||!timeout(SO_SNDTIMEO,a->timeout_ms))return 0;
 for(unsigned i=0;i<5;i++)for(unsigned j=0;j<i;j++)if(st[i].st_dev==st[j].st_dev&&st[i].st_ino==st[j].st_ino)return 0;
 return imortal_control_authority_guarded_metadata_ready();
}
int imortal_control_descriptor_v2_check(const struct imortal_control_descriptor_v2 *input){
 if(!input)return 0;
 const struct imortal_control_descriptor_v2 p=*input;
 if(p.version!=2||memcmp(p.existing[0].binding,p.existing[1].binding,32))return 0;
 for(unsigned i=0;i<2;i++)if(p.services[i]!=IMORTAL_CONTROL_STREAM&&p.services[i]!=IMORTAL_CONTROL_SEQPACKET)return 0;
 struct stat first[5],second[5];if(!snapshot(&p,first)||!snapshot(&p,second))return 0;
 for(unsigned i=0;i<5;i++)if(first[i].st_dev!=second[i].st_dev||first[i].st_ino!=second[i].st_ino||first[i].st_mode!=second[i].st_mode||first[i].st_uid!=second[i].st_uid||first[i].st_gid!=second[i].st_gid)return 0;
 return 1;
}
