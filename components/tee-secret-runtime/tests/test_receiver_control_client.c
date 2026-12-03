#define _GNU_SOURCE
#include "receiver_control_client.h"
#include "provider_supervisor.h"
#include "runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static unsigned scenario,sends,revoked,monotonic_fault;
static uint64_t wall=1001;
static void stall(void){for(;;)usleep(10000);}
static void put(uint8_t *p,uint64_t value,unsigned n){for(unsigned i=0;i<n;i++)p[n-i-1]=(uint8_t)(value>>(8*i));}
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t c,struct timespec *t){int n=__real_clock_gettime(c,t);if(!n&&c==CLOCK_MONOTONIC&&monotonic_fault)t->tv_sec+=monotonic_fault==1?16:-16;return n;}
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *data,size_t length,int flags){
 if(fd==3&&length==96){sends++;if(scenario==39&&sends==1){errno=EAGAIN;return -1;}if(scenario==40){errno=EPIPE;return -1;}if(scenario==41)return 1;}
 return __real_send(fd,data,length,flags);
}
ssize_t __real_recvmsg(int,struct msghdr *,int);
ssize_t __wrap_recvmsg(int fd,struct msghdr *m,int flags){ssize_t n=__real_recvmsg(fd,m,flags);if(fd==3&&n>0){if(scenario==12)wall=1000;if(scenario==36)revoked=1;if(scenario==37)monotonic_fault=1;if(scenario==38)monotonic_fault=2;}return n;}
static int clock_port(uint64_t *now,void *opaque){(void)opaque;if(scenario==43)stall();*now=wall;return scenario!=56;}
static int peer_current(struct imortal_receiver_result_channel p,struct imortal_receiver_result_claim c,void *opaque){(void)p;(void)opaque;assert(c.message.account[0]==3);if(scenario==42)stall();
 if(scenario==44){struct imortal_receiver_control_reply out;assert(!imortal_receiver_control_client_close());assert(!imortal_receiver_control_client_request(2));assert(imortal_receiver_control_client_poll(&out)==-1);}
 return scenario!=11&&!revoked;
}
static void fill(struct imortal_receiver_result_claim *c){
 memset(c,0,sizeof(*c));c->started_at=1000;c->message.started_at=1000;memset(c->parent_nonce,12,32);memset(c->channel_binding,13,32);
 memset(c->message.workload,1,32);memset(c->message.peer_digest,2,32);memset(c->message.account,3,32);memset(c->message.session,4,32);memset(c->message.frame_sha256,5,32);memset(c->message.nonce,6,32);memset(c->message.request_id,7,16);memset(c->message.role_bindings[0],8,32);memset(c->message.role_bindings[1],9,32);
}
static void peer(const struct imortal_receiver_result_claim *claim){
 close(3);close(5);close(6);
 for(unsigned index=1;index<=5;index++){
  uint8_t request[96];ssize_t got=recv(4,request,sizeof(request),0);if(got<=0)_exit(0);assert(got==96);
  unsigned op=request[11],seq=request[15];assert(seq==index);if(scenario==57)stall();
  struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");
  if(scenario==35&&index==4)strcpy(ids.account,"changed");
  uint8_t reply[1113]={0};assert(imortal_receiver_control_encode(op,seq,op==4?0:1010000,claim,op==3?&ids:NULL,reply));
  if(scenario==13)put(reply+24,1001000,8);
  if(scenario==14)put(reply+24,1015001,8);
  if(scenario==15)put(reply+24,9007199254740992ULL,8);
  if(scenario==58)put(reply+24,1011000,8);
  if(scenario==16)reply[11]^=1;
  if(scenario==17)reply[15]^=1;
  if(scenario==18)reply[0]^=1;
  if(scenario==19)reply[19]=0;
  if(scenario==20)reply[20]=1;
  if(scenario==21)reply[32]^=1;
  if(scenario==22)reply[64]^=1;
  if(scenario==23)reply[80]=1;
  if(scenario==24&&op==3)put(reply+80,257,2);
  if(scenario==25&&op==3)reply[82]=255;
  if(scenario==26&&op==3)reply[100]=1;
  if(scenario==27)_exit(0);
  if(scenario==34&&index==2)put(reply+24,1010001,8);
  size_t length=scenario==28?0:scenario==29?1111:scenario==30?1113:1112;
  if(scenario==31||scenario==32){unsigned count=scenario==31?1:64;struct iovec io={reply,length};char control[CMSG_SPACE(64*sizeof(int))]={0};struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));int fd=4;for(unsigned i=0;i<count;i++)memcpy((uint8_t *)CMSG_DATA(c)+i*sizeof(int),&fd,sizeof(fd));ssize_t n=sendmsg(4,&m,MSG_NOSIGNAL);(void)n;}
  else if(scenario==33){pid_t owner=getpid(),writer=fork();assert(writer>=0);if(!writer){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==owner);ssize_t n=send(4,reply,length,MSG_NOSIGNAL);(void)n;_exit(0);}assert(waitpid(writer,NULL,0)==writer);}
  else if(send(4,reply,length,MSG_NOSIGNAL)!=(ssize_t)length)_exit(0);
  if(op==4)_exit(0);
 }
 _exit(0);
}
struct inputs {pid_t creator,actor;int peer_pidfd;struct stat metadata;struct imortal_receiver_result_claim claim;};
static int entry(void *opaque){
 struct inputs *i=opaque;assert(!close(i->peer_pidfd));close(4);assert(open("/dev/null",O_RDWR)==4);
 struct imortal_receiver_result_channel profile={.version=1,.creator_pid=i->creator,.actor_pid=i->actor,.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=i->metadata.st_dev,.inode=i->metadata.st_ino};memset(profile.binding,13,32);
 if(scenario==2)profile.actor_pid=i->creator;
 if(scenario==3)profile.creator_pid++;
 if(scenario==4)profile.actor_uid++;
 if(scenario==5)profile.actor_gid++;
 if(scenario==6)profile.inode++;
 if(scenario==7)assert(!fcntl(3,F_SETFD,0));
 if(scenario==8){int no=0;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
 if(scenario==9)profile.binding[0]^=1;
 if(scenario==10)profile.version=2;
 if(scenario==52){close(3);assert(open("/dev/null",O_RDWR)==3);}
 assert(!imortal_runtime_guard_init());int begun=imortal_receiver_control_client_begin(&profile,&i->claim,clock_port,peer_current,NULL);
 if(scenario==3||scenario==6||scenario==7||scenario==8||scenario==9||scenario==10||scenario==11||scenario==51||scenario==52||scenario==56){assert(!begun);return 1;}
 assert(begun);if(scenario==50){i->claim.message.account[0]^=1;profile.actor_pid++;}
 if(scenario==45||scenario==46){assert(!imortal_receiver_control_client_request(scenario==45?5:2));assert(imortal_receiver_control_client_close());return 1;}
 if(scenario==48){assert(imortal_receiver_control_client_poll(NULL)==-1);assert(!imortal_receiver_control_client_request(1));assert(imortal_receiver_control_client_close());return 1;}
 if(scenario==49){struct imortal_receiver_control_reply out;assert(imortal_receiver_control_client_poll(&out)==-1);assert(!imortal_receiver_control_client_request(1));assert(imortal_receiver_control_client_close());return 1;}
 unsigned fail_at=1;if(scenario==0||scenario==1||scenario==39||scenario==44||scenario==50||scenario==54||scenario==55||scenario==59)fail_at=99;else if(scenario==24||scenario==25||scenario==26)fail_at=3;else if(scenario==34||scenario==53)fail_at=2;else if(scenario==35)fail_at=4;
 for(unsigned index=1;index<=(scenario==1?1:5);index++){
  unsigned op=scenario==1?4:index==1?1:index==2?2:index==5?4:3;
  if(scenario==53&&index==2)revoked=1;
  if(scenario==54&&index==5)wall=1010;
  int queued=imortal_receiver_control_client_request(op);
  if(scenario==53&&index==2){assert(!queued);break;}
  assert(queued);
  if(scenario==47){assert(!imortal_receiver_control_client_request(2));break;}
  struct imortal_receiver_control_reply out;int result=0;
  for(unsigned n=0;n<8194&&!result;n++){result=imortal_receiver_control_client_poll(&out);if(!result)usleep(1000);}
  if(index==fail_at){assert(result==-1);uint8_t zero[sizeof(out)]={0};assert(!memcmp(&out,zero,sizeof(out)));break;}
  assert(result==(op==4?2:1)&&out.opcode==op&&out.sequence==index&&out.expires_ms==(op==4?0:1010000));
  if(op==3)assert(!strcmp(out.principal.account,"account")&&!strcmp(out.principal.session,"session"));
 }
 for(int fd=7;fd<256;fd++)assert(fcntl(fd,F_GETFD)==-1);
 assert(imortal_receiver_control_client_close());assert(!imortal_receiver_control_client_begin(&profile,&i->claim,clock_port,peer_current,NULL));return 1;
}
static int prepare(void *opaque){(void)opaque;for(int fd=3;fd<=6;fd++)close(fd);return 1;}
int main(int argc,char **argv){
 assert(argc==2);scenario=(unsigned)atoi(argv[1]);struct inputs i={.creator=getpid()};fill(&i.claim);
 if(scenario==58||scenario==59)i.claim.message.started_at=995;
 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&pair[0]==3&&pair[1]==4);assert(open("/dev/null",O_RDWR)==5&&open("/dev/null",O_RDWR)==6);int yes=1;assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))&&!fstat(3,&i.metadata));
 i.peer_pidfd=-1;struct clone_args peer_args={.flags=CLONE_PIDFD,.pidfd=(uint64_t)(uintptr_t)&i.peer_pidfd,.exit_signal=SIGCHLD};
 pid_t server=(pid_t)syscall(SYS_clone3,&peer_args,sizeof(peer_args));assert(server>=0);if(!server){assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==i.creator);peer(&i.claim);}assert(i.peer_pidfd>=7);i.actor=server;
 if(scenario==51){uint8_t unsolicited[1112];assert(imortal_receiver_control_encode(1,1,1010000,&i.claim,NULL,unsolicited));assert(send(4,unsolicited,1112,MSG_NOSIGNAL)==1112);}
 for(int fd=0;fd<3;fd++)assert(dup2(5,fd)==fd);
 assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);struct imortal_provider_supervision s={0};int result=imortal_provider_supervise(&s,(scenario==42||scenario==43||scenario==57)?250:3000,entry,prepare,&i);assert(result==!(scenario==42||scenario==43||scenario==57));
 if(s.child.pid>0&&!s.retirement.reaped){struct pollfd ready={.fd=s.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);assert(waitpid(s.child.pid,NULL,0)==s.child.pid);close(s.child.pidfd);close(s.child.bootstrap);}
 assert(!s.cleanup_uncertain);errno=0;int killed=(int)syscall(SYS_pidfd_send_signal,i.peer_pidfd,SIGKILL,NULL,0);assert(!killed||errno==ESRCH);assert(waitpid(server,NULL,0)==server);assert(!close(i.peer_pidfd));
 for(int fd=3;fd<256;fd++)assert(fcntl(fd,F_GETFD)==-1);
 errno=0;assert(waitpid(-1,NULL,WNOHANG)==-1&&errno==ECHILD);return 0;
}
