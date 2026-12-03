#define _GNU_SOURCE
#include "control_authority_reply.h"
#include "control_terminal_output.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/sha.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int separate(const void *a,size_t an,const void *b,size_t bn){
 uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
 return a&&b&&x<=UINTPTR_MAX-an&&y<=UINTPTR_MAX-bn&&(x+an<=y||y+bn<=x);
}
static uint64_t number(const unsigned char *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=v<<8|p[i];return v;}
static int nonzero(const unsigned char *p,unsigned n){unsigned v=0;for(unsigned i=0;i<n;i++)v|=p[i];return v!=0;}
static int fresh(struct imortal_control_authority_reply *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->last.tv_sec||(now.tv_sec==s->last.tv_sec&&now.tv_nsec<s->last.tv_nsec))return 0;
 time_t sec=now.tv_sec-s->started.tv_sec;long ns=now.tv_nsec-s->started.tv_nsec;if(ns<0){sec--;ns+=1000000000;}
 if(sec<0||sec>5||(uint64_t)sec*1000+(unsigned long)ns/1000000>=s->channel.timeout_ms)return 0;
 s->last=now;return 1;
}
static int live(const struct imortal_control_authority_reply *s){
 struct stat st;struct ucred peer;int type=0,pass=0,flags=fcntl(10,F_GETFD),mode=fcntl(10,F_GETFL);socklen_t n=sizeof(type),m=sizeof(pass),k=sizeof(peer);
 return s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&s->owner==s->thread&&getuid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&
  flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_NONBLOCK)&&(mode&O_ACCMODE)==O_RDWR&&!fstat(10,&st)&&S_ISSOCK(st.st_mode)&&
  (uint64_t)st.st_dev==s->channel.device&&(uint64_t)st.st_ino==s->channel.inode&&
  !getsockopt(10,SOL_SOCKET,SO_TYPE,&type,&n)&&n==sizeof(type)&&type==SOCK_SEQPACKET&&
  !getsockopt(10,SOL_SOCKET,SO_PASSCRED,&pass,&m)&&m==sizeof(pass)&&pass==1&&
  !getsockopt(10,SOL_SOCKET,SO_PEERCRED,&peer,&k)&&k==sizeof(peer)&&peer.pid==(pid_t)s->channel.creator_pid&&peer.uid==s->channel.creator_uid&&peer.gid==s->channel.creator_gid;
}
int imortal_control_authority_reply_begin(struct imortal_control_authority_reply *s,const struct imortal_control_authority_channel *p,unsigned pid,unsigned uid,unsigned gid,const unsigned char r[132]){
 if(!s)return 0;
 if(s->used){s->finished=1;return 0;}
 if((p&&!separate(s,sizeof(*s),p,sizeof(*p)))||(r&&!separate(s,sizeof(*s),r,132))){s->used=1;s->finished=1;return 0;}
 s->used=1;s->finished=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!p||!r||s->owner!=s->thread||!pid||pid>INT_MAX||pid==(unsigned)getpid()||!uid||!gid)return 0;
 s->channel=*p;s->writer_pid=pid;s->writer_uid=uid;s->writer_gid=gid;
 if(memcmp(r,"IMHCQ001",8)||!number(r+8,8)||number(r+8,8)>=((uint64_t)1<<63)||number(r+16,4)<1||number(r+16,4)>3||memcmp(r+20,p->scope_binding,32)||
  number(r+52,4)!=(uint32_t)getpid()||number(r+56,4)!=geteuid()||number(r+60,4)!=p->creator_pid||number(r+64,4)!=p->creator_uid||!nonzero(r+68,32)||!nonzero(r+100,32)||
  clock_gettime(CLOCK_MONOTONIC,&s->started)||!imortal_control_authority_channel_check(&s->channel)||!SHA256(r,132,s->request_hash))return 0;
 s->last=s->started;if(!fresh(s)||!live(s))return 0;s->finished=0;return 1;
}
int imortal_control_authority_reply_step(struct imortal_control_authority_reply *s,unsigned char out[120]){
 if(!imortal_control_terminal_output(s,sizeof(*s),s?&s->used:NULL,s?&s->finished:NULL,out,120))return -1;
 s->finished=I_MORTAL_CONTROL_VERIFYING;
 if(++s->steps>1024||!live(s)||!fresh(s)){s->finished=1;return -1;}
 unsigned char bytes[120];union{struct cmsghdr aligned;unsigned char bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(16*sizeof(int))];}ancillary;
 memset(&ancillary,0,sizeof(ancillary));struct iovec iov={.iov_base=bytes,.iov_len=sizeof(bytes)};struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};
 ssize_t got=recvmsg(10,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(got<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){if(s->finished==I_MORTAL_CONTROL_VERIFYING&&live(s)&&fresh(s)&&s->finished==I_MORTAL_CONTROL_VERIFYING){s->finished=0;return 0;}s->finished=1;return -1;}
 int phase_ok=s->finished==I_MORTAL_CONTROL_VERIFYING;
 s->finished=1;unsigned credentials=0;int allowed=phase_ok;struct ucred writer={0};
 for(struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)){
  if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS){
   allowed=0;if(c->cmsg_len>=CMSG_LEN(0)){size_t count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int *)CMSG_DATA(c);for(size_t i=0;i<count;i++)close(fds[i]);}
  }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(writer))){memcpy(&writer,CMSG_DATA(c),sizeof(writer));credentials++;}
  else allowed=0;
 }
 if(got!=120||msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||!allowed||credentials!=1||writer.pid!=(pid_t)s->writer_pid||writer.uid!=s->writer_uid||writer.gid!=s->writer_gid||
  memcmp(bytes,"IMHCR001",8)||memcmp(bytes+8,s->request_hash,32)||!live(s)||!fresh(s))return -1;
 memcpy(out,bytes,120);return 1;
}
