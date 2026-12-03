#define _GNU_SOURCE
#include "admission_acceptor_v1.h"
#include "runtime_guard.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
struct context {unsigned mode,calls;struct imortal_admission_listener_pin_v1 *input,expected;};
static int current(struct imortal_admission_listener_pin_v1 p,void *value){
 struct context *c=value;c->calls++;assert(p.inode==c->expected.inode);
 if(c->mode==19&&c->calls==1)return 0;
 if(c->mode==20&&c->calls==2)return 0;
 if(c->mode==21&&c->calls==1)assert(!close(3));
 if(c->mode==22&&c->calls==2)assert(!fcntl(3,F_SETFD,0));
 if(c->mode==23&&c->calls==2)usleep(350000);
 if(c->mode==36&&c->calls==1)usleep(350000);
 if(c->mode==25)return -1;
 if(c->mode==26&&c->calls==1)c->input->inode++;
 if(c->mode==28&&c->calls==2)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==5);
 return 1;
}
int main(int argc,char **argv){
 struct rlimit parent_core={0,0};assert(!setrlimit(RLIMIT_CORE,&parent_core));
 assert(argc==2&&getuid()!=0&&getgid()!=0);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<42);
 int ipv6=mode==30||mode==31,family=ipv6?AF_INET6:AF_INET;
 int listener=socket(family,(mode==32?SOCK_DGRAM:SOCK_STREAM)|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(listener==3);
 struct sockaddr_storage address={0};socklen_t length;
 if(ipv6){struct sockaddr_in6 *a=(struct sockaddr_in6 *)&address;a->sin6_family=AF_INET6;a->sin6_addr=in6addr_loopback;length=sizeof(*a);}
 else {struct sockaddr_in *a=(struct sockaddr_in *)&address;a->sin_family=AF_INET;a->sin_addr.s_addr=htonl(INADDR_LOOPBACK);length=sizeof(*a);}
 assert(!bind(listener,(struct sockaddr *)&address,length));if(mode!=32&&mode!=33)assert(!listen(listener,2));
 assert(!getsockname(listener,(struct sockaddr *)&address,&length));
 struct stat st;assert(!fstat(listener,&st));struct imortal_admission_listener_pin_v1 p={.device=(uint64_t)st.st_dev,.inode=st.st_ino,.uid=getuid(),.gid=getgid(),.timeout_ms=250,.family=(uint16_t)family};p.scope[0]=1;
 if(ipv6){struct sockaddr_in6 *a=(struct sockaddr_in6 *)&address;p.port=ntohs(a->sin6_port);memcpy(p.address,&a->sin6_addr,16);}
 else {struct sockaddr_in *a=(struct sockaddr_in *)&address;p.port=ntohs(a->sin_port);memcpy(p.address,&a->sin_addr,4);}
 int client=-1;if(mode!=24&&mode!=32&&mode!=33){client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);assert(client==4);assert(!connect(client,(struct sockaddr *)&address,length));}
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);
  if(client>=0)assert(!close(client));
  int blackhole=open("/dev/null",O_RDWR|O_CLOEXEC);assert(blackhole>=4);
  for(int fd=0;fd<3;fd++)assert(dup2(blackhole,fd)==fd);
  assert(!close(blackhole));struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
  /* Operator launcher fixture only: do not leak the invoking shell's handles.
   * Production acceptor rejects extras; it never performs this cleanup. */
  assert(!syscall(SYS_close_range,4U,~0U,0));
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  switch(mode){
   case 1:p.inode++;break;case 2:p.device++;break;case 3:p.uid++;break;case 4:p.gid++;break;
   case 5:p.port=p.port==65535?65534:p.port+1;break;case 6:p.address[0]^=1;break;
   case 7:memset(p.scope,0,32);break;case 8:p.timeout_ms=249;break;case 9:p.timeout_ms=5001;break;
   case 12:assert(!fcntl(3,F_SETFD,0));break;case 13:assert(!fcntl(3,F_SETFL,O_RDWR));break;
   case 14:assert(dup3(3,4,O_CLOEXEC)==4);break;case 15:assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==4);break;
   case 16:{int yes=1;assert(!setsockopt(3,SOL_SOCKET,SO_REUSEPORT,&yes,sizeof(yes)));break;}
   case 17:assert(!prctl(PR_SET_DUMPABLE,1));break;case 18:memset(p.address,0,16);break;
   case 27:assert(!imortal_runtime_guard_init());break;case 29:p.family=AF_UNIX;break;
   case 31:p.address[15]=2;break;case 34:p.timeout_ms=1;break;
   case 35:{
    struct sock_filter filter[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_accept4,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EIO),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog program={.len=4,.filter=filter};assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));break;
   }
  }
  struct context c={.mode=mode,.input=&p,.expected=p};int fd;
  if(mode>=37){struct timespec now;assert(!clock_gettime(CLOCK_MONOTONIC,&now));uint64_t end=(uint64_t)now.tv_sec*1000000000+(uint64_t)now.tv_nsec;
   if(mode==37)end=0;else if(mode==38)end--;else if(mode==39)end+=1000000000;else end+=100000000;
   if(mode==41)usleep(150000);
   fd=imortal_admission_accept_before_v1(&p,current,&c,end);
  }else fd=imortal_admission_accept_once_v1(mode==11?NULL:&p,mode==10?NULL:current,&c);
  int success=mode==0||mode==26||mode==30||mode==40;assert((fd>=4)==success);
  if(success){assert(c.calls==2);assert(fcntl(fd,F_GETFD)&FD_CLOEXEC);assert(fcntl(fd,F_GETFL)&O_NONBLOCK);assert(!close(fd));}
  else if(mode==20||mode==22||mode==23||mode==28||mode==35||mode==36){errno=0;assert(fcntl(4,F_GETFD)==-1&&errno==EBADF);}
  if(mode!=21)assert(fcntl(3,F_GETFD)>=0);
  if(mode==14||mode==15)assert(fcntl(4,F_GETFD)>=0);
  if(mode==28)assert(fcntl(5,F_GETFD)>=0);
  unsigned calls=c.calls;assert(imortal_admission_accept_once_v1(&p,current,&c)==-1&&c.calls==calls);
  _exit(0);
 }
 assert(!close(listener));int status=0;assert(waitpid(child,&status,0)==child);if(client>=0)assert(!close(client));
 if(!WIFEXITED(status)||WEXITSTATUS(status))fprintf(stderr,"operator child status %d\n",status);
 assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);puts("{\"passed\":true}");return 0;
}
