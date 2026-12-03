/* I_Mortal operator-only Linux public socket fixture. Never an app entry. */
#define _GNU_SOURCE
#include "../consume_channel_v1.h"
#include "../../../tee-secret-runtime/runtime_guard.h"
#include <fcntl.h>
#include <errno.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
static const char *mode;
int I_Mortal_consume_request_sha256_v1(uint8_t out[32],const uint8_t in[224]){if(!strcmp(mode,"hashfail"))return 0;return SHA256(in,224,out)!=NULL;}
static void pause_ms(unsigned ms){struct timespec t={.tv_sec=ms/1000,.tv_nsec=(long)(ms%1000)*1000000};nanosleep(&t,NULL);}
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __real_recvmsg(int,struct msghdr *,int);
ssize_t __wrap_send(int fd,const void *data,size_t size,int flags){
 static unsigned calls;
 if(!strcmp(mode,"partial-send"))return 223;
 if(!strcmp(mode,"send-error")){errno=EINTR;return -1;}
 if(!strcmp(mode,"send-eagain")&&!calls++){errno=EAGAIN;return -1;}
 return __real_send(fd,data,size,flags);
}
ssize_t __wrap_recvmsg(int fd,struct msghdr *msg,int flags){
 static unsigned calls;size_t capacity=msg->msg_controllen;
 if(!strcmp(mode,"recv-error")){errno=EINTR;return -1;}
 if(!strcmp(mode,"recv-eagain")&&!calls++){errno=EAGAIN;return -1;}
 if(!strcmp(mode,"queued-close"))pause_ms(100);
 ssize_t got=__real_recvmsg(fd,msg,flags);
 if(got>0&&!strcmp(mode,"ancillary")){struct cmsghdr *c=CMSG_FIRSTHDR(msg);if(c)c->cmsg_type=0x7fff;}
 if(got>0&&!strcmp(mode,"duplicate-credentials")){
  struct cmsghdr *c=CMSG_FIRSTHDR(msg);
  if(c&&CMSG_ALIGN(c->cmsg_len)*2<=capacity){size_t n=CMSG_ALIGN(c->cmsg_len);memcpy((uint8_t *)msg->msg_control+n,c,n);msg->msg_controllen=n*2;}
 }
 return got;
}
int main(int argc,char **argv){
 if(argc!=9)exit(10);
 mode=argv[1];int incoming=atoi(argv[2]);
 if(incoming!=14)exit(11);
 int on=1;struct timeval timeout={.tv_usec=256000};
 if(fcntl(14,F_SETFD,FD_CLOEXEC)||fcntl(14,F_SETFL,O_RDWR|O_NONBLOCK)||
  setsockopt(14,SOL_SOCKET,SO_PASSCRED,&on,sizeof(on))||setsockopt(14,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))||
  setsockopt(14,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)))exit(12);
 if(strcmp(mode,"nnp")&&prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))exit(13);
 if(strcmp(mode,"dumpable")&&prctl(PR_SET_DUMPABLE,0,0,0,0))exit(14);
 struct I_Mortal_consume_request_v1 r={.epoch=7,.started=1700000000,.expires=1700000005};
 r.authority_namespace[0]=1;r.reservation_key[0]=2;r.claim_digest[0]=3;r.challenge[0]=4;r.consumer_binding[0]=5;
 struct I_Mortal_consume_channel_pin_v1 p={.device=strtoull(argv[3],NULL,10),.inode=strtoull(argv[4],NULL,10),
  .creator_pid=(uint32_t)strtoul(argv[5],NULL,10),.creator_uid=(uint32_t)strtoul(argv[6],NULL,10),
  .creator_gid=(uint32_t)strtoul(argv[7],NULL,10),.writer_pid=(uint32_t)strtoul(argv[8],NULL,10),
  .writer_uid=(uint32_t)getuid(),.writer_gid=(uint32_t)getgid(),.timeout_ms=256};
 memcpy(p.consumer_binding,r.consumer_binding,32);
 if(!strcmp(mode,"creator"))p.creator_pid++;
 if(!strcmp(mode,"inode"))p.inode++;
 if(!strcmp(mode,"device"))p.device++;
 if(!strcmp(mode,"rootuid"))p.creator_uid=0;
 if(!strcmp(mode,"scope"))p.consumer_binding[0]++;
 int extra=-1;if(!strcmp(mode,"extra")){extra=dup(14);if(extra<0)exit(15);}
 if(!strcmp(mode,"nonblock"))fcntl(14,F_SETFL,O_RDWR);
 if(!strcmp(mode,"cloexec"))fcntl(14,F_SETFD,0);
 if(!strcmp(mode,"passcred")){on=0;setsockopt(14,SOL_SOCKET,SO_PASSCRED,&on,sizeof(on));}
 struct I_Mortal_consume_channel_attempt_v1 state={0};
 int begin=I_Mortal_consume_channel_v1_begin(&state,&p,&r);
 if(extra>=0)close(extra);
 int early=!strcmp(mode,"creator")||!strcmp(mode,"inode")||!strcmp(mode,"device")||!strcmp(mode,"rootuid")||
  !strcmp(mode,"scope")||!strcmp(mode,"extra")||!strcmp(mode,"nonblock")||!strcmp(mode,"cloexec")||
  !strcmp(mode,"passcred")||!strcmp(mode,"nnp")||!strcmp(mode,"dumpable")||!strcmp(mode,"stream");
 if(early)exit(begin?20:0);
 if(!begin){
  const int only[]={14};
  if(imortal_runtime_guard_null_standard_streams())exit(41);
  if(imortal_runtime_guard_inherited_descriptors(only,1))exit(42);
  if(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)exit(43);
  if(prctl(PR_GET_DUMPABLE,0,0,0,0)!=0)exit(44);
  struct ucred peer={0};socklen_t length=sizeof(peer);
  if(getsockopt(14,SOL_SOCKET,SO_PEERCRED,&peer,&length)||peer.pid!=(pid_t)p.creator_pid||peer.uid!=p.creator_uid||peer.gid!=p.creator_gid)exit(45);
  struct stat st;if(fstat(14,&st)||(uint64_t)st.st_dev!=p.device||(uint64_t)st.st_ino!=p.inode)exit(46);
  exit(21);
 }
 if(!strcmp(mode,"deadline"))pause_ms(300);
 if(!strcmp(mode,"replace")){
  int pair[2];if(socketpair(AF_UNIX,SOCK_SEQPACKET,0,pair))exit(22);
  close(14);int replacement=fcntl(pair[0],F_DUPFD_CLOEXEC,14);
  if(replacement<0){close(pair[0]);close(pair[1]);exit(22);}
  if(replacement!=14){close(replacement);close(pair[0]);close(pair[1]);exit(22);}
  close(pair[0]);close(pair[1]);
 }
 if(!strcmp(mode,"after-nonblock"))fcntl(14,F_SETFL,O_RDWR);
 if(!strcmp(mode,"after-passcred")){on=0;setsockopt(14,SOL_SOCKET,SO_PASSCRED,&on,sizeof(on));}
 if(!strcmp(mode,"steps"))state.steps=1024;
 unsigned claim=0;int result=0;unsigned observations=0;int delayed=0;
 while(result==0&&observations++<2000){
  claim=99;result=I_Mortal_consume_channel_v1_step(&state,&claim);
  if(result<=0&&claim)exit(23);
  if(!strcmp(mode,"queued-close")&&state.sent&&!delayed){pause_ms(100);delayed=1;}
  if(!result)pause_ms(1);
 }
 int positive=!strcmp(mode,"valid")||!strcmp(mode,"denied")||!strcmp(mode,"uncertain")||!strcmp(mode,"distinct-writer")||!strcmp(mode,"send-eagain")||!strcmp(mode,"recv-eagain");
 unsigned expected=!strcmp(mode,"denied")?2:!strcmp(mode,"uncertain")?3:1;
 if(positive?(result!=1||claim!=expected):(result!=-1||claim!=0))exit(24);
 claim=99;if(I_Mortal_consume_channel_v1_step(&state,&claim)!=-1||claim)exit(25);
 if(I_Mortal_consume_channel_v1_begin(&state,&p,&r))exit(26);
 const int inventory[]={14};if(imortal_runtime_guard_inherited_descriptors(inventory,1))exit(27);
 exit(0);
}

