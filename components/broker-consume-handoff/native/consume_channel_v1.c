#define _GNU_SOURCE
#include "consume_channel_v1.h"
static int separate(const void *a,size_t an,const void *b,size_t bn){uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;return a&&b&&x<=UINTPTR_MAX-an&&y<=UINTPTR_MAX-bn&&(x+an<=y||y+bn<=x);}
#if defined(__linux__) && !defined(__ANDROID__)
#include "../../tee-secret-runtime/runtime_guard.h"
#include <errno.h>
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
#include <time.h>
#include <unistd.h>
static int budget(struct I_Mortal_consume_channel_attempt_v1 *s){
 struct timespec n;if(clock_gettime(CLOCK_MONOTONIC,&n)||n.tv_sec<0||n.tv_nsec<0||n.tv_nsec>=1000000000||
  (uint64_t)n.tv_sec<s->last_sec||((uint64_t)n.tv_sec==s->last_sec&&(uint32_t)n.tv_nsec<s->last_ns))return 0;
 uint64_t sec=(uint64_t)n.tv_sec-s->started_sec;if(sec>5)return 0;
 int64_t ns=(int64_t)sec*1000000000+n.tv_nsec-s->started_ns;
 if(ns<0||(uint64_t)ns>=(uint64_t)s->pin.timeout_ms*1000000)return 0;
 s->last_sec=(uint64_t)n.tv_sec;s->last_ns=(uint32_t)n.tv_nsec;return 1;
}
static int basic(const struct I_Mortal_consume_channel_attempt_v1 *s){
 struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};
 const int inventory[]={14};
 if(s->owner!=(uint32_t)getpid()||s->thread!=(uint32_t)syscall(SYS_gettid)||s->owner!=s->thread||
  !getuid()||!getgid()||getuid()!=geteuid()||getgid()!=getegid()||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||
  prctl(PR_GET_DUMPABLE,0,0,0,0)!=0||syscall(SYS_capget,&h,d)||imortal_runtime_guard_owner()==0||
  imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,1))return 0;
 for(unsigned i=0;i<2;i++)if(d[i].effective||d[i].permitted||d[i].inheritable)return 0;
 return 1;
}
static int timeout(int option,unsigned expected){
 struct timeval t={0};socklen_t n=sizeof(t);
 return !getsockopt(14,SOL_SOCKET,option,&t,&n)&&n==sizeof(t)&&t.tv_sec>=0&&t.tv_sec<=5&&t.tv_usec>=0&&t.tv_usec<1000000&&
  (uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_usec==(uint64_t)expected*1000;
}
static int live(struct I_Mortal_consume_channel_attempt_v1 *s){
 struct stat st;struct ucred peer;struct sockaddr_un address={0};
 int flags=fcntl(14,F_GETFD),mode=fcntl(14,F_GETFL),kind=0,pass=0;
 socklen_t a=sizeof(kind),b=sizeof(pass),c=sizeof(peer),d=sizeof(address);
 struct pollfd poller={.fd=14,.events=POLLIN|POLLRDHUP};
 return basic(s)&&budget(s)&&flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_NONBLOCK)&&(mode&O_ACCMODE)==O_RDWR&&
  !fstat(14,&st)&&S_ISSOCK(st.st_mode)&&(uint64_t)st.st_dev==s->pin.device&&(uint64_t)st.st_ino==s->pin.inode&&
  st.st_uid==s->pin.creator_uid&&st.st_gid==s->pin.creator_gid&&
  !getsockopt(14,SOL_SOCKET,SO_TYPE,&kind,&a)&&a==sizeof(kind)&&kind==SOCK_SEQPACKET&&
  !getsockopt(14,SOL_SOCKET,SO_PASSCRED,&pass,&b)&&b==sizeof(pass)&&pass==1&&
  !getsockopt(14,SOL_SOCKET,SO_PEERCRED,&peer,&c)&&c==sizeof(peer)&&peer.pid==(pid_t)s->pin.creator_pid&&
  peer.uid==s->pin.creator_uid&&peer.gid==s->pin.creator_gid&&
  !getpeername(14,(struct sockaddr *)&address,&d)&&address.sun_family==AF_UNIX&&
  timeout(SO_RCVTIMEO,s->pin.timeout_ms)&&timeout(SO_SNDTIMEO,s->pin.timeout_ms)&&
  poll(&poller,1,0)>=0&&!(poller.revents&(POLLHUP|POLLRDHUP|POLLERR|POLLNVAL))&&budget(s);
}
int I_Mortal_consume_channel_v1_begin(struct I_Mortal_consume_channel_attempt_v1 *s,const struct I_Mortal_consume_channel_pin_v1 *pin,const struct I_Mortal_consume_request_v1 *r){
 if(!s||!pin||!r||!separate(s,sizeof(*s),pin,sizeof(*pin))||!separate(s,sizeof(*s),r,sizeof(*r)))return 0;
 if(s->used){s->finished=1;return 0;}
 s->used=1;s->finished=1;s->owner=(uint32_t)getpid();s->thread=(uint32_t)syscall(SYS_gettid);
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<0||now.tv_nsec<0||now.tv_nsec>=1000000000)return 0;
 s->started_sec=s->last_sec=(uint64_t)now.tv_sec;s->started_ns=s->last_ns=(uint32_t)now.tv_nsec;
 s->pin=*pin;s->expected=*r;
 if(!pin->device||!pin->inode||!pin->creator_pid||pin->creator_pid>INT_MAX||pin->creator_pid==s->owner||
  !pin->writer_pid||pin->writer_pid>INT_MAX||pin->writer_pid==s->owner||!pin->creator_uid||!pin->creator_gid||
  !pin->writer_uid||!pin->writer_gid||pin->timeout_ms<250||pin->timeout_ms>5000||
  memcmp(pin->consumer_binding,r->consumer_binding,32)||!I_Mortal_consume_request_v1_encode(s->request,&s->expected)||!live(s))return 0;
 s->finished=0;return 1;
}
int I_Mortal_consume_channel_v1_step(struct I_Mortal_consume_channel_attempt_v1 *s,uint32_t *out){
 if(!s){if(out)*out=0;return -1;}
 if(!out||!separate(out,sizeof(*out),s,sizeof(*s))){s->used=1;s->finished=1;return -1;}
 *out=0;if(!s->used||s->finished||s->busy){s->used=1;s->finished=1;return -1;}
 s->busy=1;
 if(++s->steps>1024||!live(s)){s->finished=1;s->busy=0;return -1;}
 if(!s->sent){
  s->sent=1;ssize_t sent=send(14,s->request,224,MSG_DONTWAIT|MSG_NOSIGNAL);
  if(sent<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){
   s->sent=0;if(!s->finished&&live(s)){s->busy=0;return 0;}
  }
  if(sent!=224||s->finished||!live(s)){s->finished=1;s->busy=0;return -1;}
 }
 uint8_t wire[224];union{struct cmsghdr align;uint8_t bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(16*sizeof(int))];}control;
 memset(&control,0,sizeof(control));struct iovec iov={.iov_base=wire,.iov_len=sizeof(wire)};
 struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t got=recvmsg(14,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(got<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){
  if(!s->finished&&live(s)){s->busy=0;return 0;}
  s->finished=1;s->busy=0;return -1;
 }
 s->finished=1;unsigned credentials=0;int allowed=1;struct ucred writer={0};
 if(msg.msg_controllen>sizeof(control.bytes)){msg.msg_controllen=sizeof(control.bytes);allowed=0;}
 for(struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)){
  size_t offset=(size_t)((uint8_t *)c-control.bytes);
  if(c->cmsg_len<CMSG_LEN(0)||offset>msg.msg_controllen||c->cmsg_len>msg.msg_controllen-offset){allowed=0;break;}
  if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS){
   allowed=0;if(c->cmsg_len>=CMSG_LEN(0)){size_t count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int *)CMSG_DATA(c);for(size_t i=0;i<count;i++)close(fds[i]);}
  }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(writer))){memcpy(&writer,CMSG_DATA(c),sizeof(writer));credentials++;}
  else allowed=0;
 }
 uint32_t claim=0;
 int ok=got==224&&!(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))&&allowed&&credentials==1&&
  writer.pid==(pid_t)s->pin.writer_pid&&writer.uid==s->pin.writer_uid&&writer.gid==s->pin.writer_gid&&
  live(s)&&I_Mortal_consume_unsigned_report_v1_parse(&claim,&s->expected,wire,224)&&live(s);
 s->busy=0;if(!ok)return -1;*out=claim;return 1;
}
#else
/* No emulated peer identity, software authorization or generic socket fallback. */
int I_Mortal_consume_channel_v1_begin(struct I_Mortal_consume_channel_attempt_v1 *s,const struct I_Mortal_consume_channel_pin_v1 *p,const struct I_Mortal_consume_request_v1 *r){(void)s;(void)p;(void)r;return 0;}
int I_Mortal_consume_channel_v1_step(struct I_Mortal_consume_channel_attempt_v1 *s,uint32_t *out){if(s){s->used=1;s->finished=1;if(out&&!separate(out,sizeof(*out),s,sizeof(*s)))return -1;}if(out)*out=0;return -1;}
#endif
