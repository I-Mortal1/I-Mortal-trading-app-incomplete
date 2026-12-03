#define _GNU_SOURCE
#include "admission_acceptor_v1.h"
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
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
/* I_Mortal isolated operator fixture; never included in the native archive. */
struct context {unsigned mode,listener_calls,handoff_calls;};
struct reader_context {unsigned mode,calls;};
static uint64_t get(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|p[i];return v;}
static void deny_syscall(int number){
 struct sock_filter filter[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(unsigned)number,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EIO),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
 struct sock_fprog program={.len=4,.filter=filter};assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
}
static void deny_listener_close(void){
 struct sock_filter filter[]={
  BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_close,0,3),
  BPF_STMT(BPF_LD|BPF_W|BPF_ABS,16),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,3,0,1),
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EIO),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
 struct sock_fprog program={.len=6,.filter=filter};assert(!syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program));
}
static int reader_current(struct imortal_admission_capsule_v1 capsule,void *value){
 struct reader_context *c=value;unsigned call=++c->calls;assert(!memcmp(capsule.bytes,"IMAH0001",8));
 if((c->mode==27&&call==1)||(c->mode==28&&call==2))return 0;
 if(c->mode==29)memset(&capsule,0,sizeof(capsule));
 if(c->mode==30&&call==1)assert(dup3(4,5,O_CLOEXEC)==5);
 if(c->mode==34&&call==1)usleep(350000);
 return 1;
}
static int listener_current(struct imortal_admission_listener_pin_v1 p,void *context){
 struct context *c=context;c->listener_calls++;assert(p.inode);
 return c->mode!=20;
}
static int handoff_current(struct imortal_admission_capsule_v1 capsule,void *context){
 struct context *c=context;unsigned call=++c->handoff_calls;
 assert(!memcmp(capsule.bytes,"IMAH0001",8));assert(get(capsule.bytes+128,4)==(uint32_t)getpid());
 if((c->mode==3&&call==1)||(c->mode==4&&call==2)||(c->mode==5&&call==3))return 0;
 if(c->mode==6)memset(&capsule,0,sizeof(capsule)); /* By-value isolation. */
 if((c->mode==7&&call==1)||(c->mode==8&&call==2)||(c->mode==9&&call==3))assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=5);
 if((c->mode==10&&call==1)||(c->mode==11&&call==2)||(c->mode==12&&call==3))usleep(350000);
 if(c->mode==13&&call==1)deny_syscall(SYS_memfd_create);
 if(c->mode==14&&call==1)deny_syscall(SYS_write);
 if(c->mode==15&&call==1)deny_syscall(SYS_pread64);
 if(c->mode==16&&call==2)deny_syscall(SYS_dup3);
 if(c->mode==17&&call==2)deny_listener_close();
 if((c->mode==21&&call==1)||(c->mode==22&&call==2)||(c->mode==23&&call==3))assert(!fcntl(call==3?3:4,F_SETFD,0));
 return 1;
}
int main(int argc,char **argv){
 struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 assert(argc==2&&getuid()!=0&&getgid()!=0);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<40);
 int family=mode==1?AF_INET6:AF_INET;
 int listener=socket(family,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);assert(listener==3);
 struct sockaddr_storage address={0};socklen_t length;
 if(family==AF_INET){struct sockaddr_in *a=(struct sockaddr_in *)&address;a->sin_family=family;a->sin_addr.s_addr=htonl(INADDR_LOOPBACK);length=sizeof(*a);}
 else {struct sockaddr_in6 *a=(struct sockaddr_in6 *)&address;a->sin6_family=family;a->sin6_addr=in6addr_loopback;length=sizeof(*a);}
 assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,2)&&!getsockname(listener,(struct sockaddr *)&address,&length));
 struct stat st;assert(!fstat(listener,&st));
 struct imortal_admission_listener_pin_v1 pin={.device=(uint64_t)st.st_dev,.inode=st.st_ino,.uid=getuid(),.gid=getgid(),.family=(uint16_t)family,.timeout_ms=250};pin.scope[0]=1;
 if(family==AF_INET){struct sockaddr_in *a=(struct sockaddr_in *)&address;pin.port=ntohs(a->sin_port);memcpy(pin.address,&a->sin_addr,4);}
 else {struct sockaddr_in6 *a=(struct sockaddr_in6 *)&address;pin.port=ntohs(a->sin6_port);memcpy(pin.address,&a->sin6_addr,16);}
 int client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);assert(client==4&&!connect(client,(struct sockaddr *)&address,length));
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);assert(!close(client));
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=4);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);assert(!close(null));
  /* Fixture cleanup only; production denies all unexpected handles. */
  assert(!syscall(SYS_close_range,4U,~0U,0));assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_DUMPABLE,0));
  struct context context={.mode=mode};struct imortal_admission_capsule_v1 output;memset(&output,0xff,sizeof(output));
  if(mode==19)pin.inode++;
  if(mode==18){assert(!imortal_admission_accept_map_once_v1(&pin,listener_current,handoff_current,&context,(struct imortal_admission_capsule_v1 *)&pin));assert(!context.listener_calls);_exit(0);}
  int good=imortal_admission_accept_map_once_v1(&pin,listener_current,mode==2?NULL:handoff_current,&context,&output);
  int success=mode==0||mode==1||mode==6||mode>=24;assert(good==success);
  if(success){
   assert(context.listener_calls==2&&context.handoff_calls==3);
   assert(!fstat(3,&st)&&S_ISSOCK(st.st_mode));assert(get(output.bytes+8,8)==(uint64_t)st.st_dev&&get(output.bytes+16,8)==st.st_ino);
   assert(get(output.bytes+24,4)==getuid()&&get(output.bytes+28,4)==getgid()&&get(output.bytes+32,4)==(unsigned)family&&get(output.bytes+36,4)==pin.port);
   assert(get(output.bytes+120,8)-get(output.bytes+112,8)==250000000);
   assert(fcntl(3,F_GETFD)&FD_CLOEXEC);assert(fcntl(3,F_GETFL)&O_NONBLOCK);
   assert((fcntl(4,F_GETFL)&O_ACCMODE)==O_RDONLY&&(fcntl(4,F_GETFD)&FD_CLOEXEC)&&fcntl(4,F_GET_SEALS)==15);
   uint8_t bytes[192];assert(pread(4,bytes,sizeof(bytes),0)==192&&!memcmp(bytes,output.bytes,192));
   errno=0;assert(write(4,bytes,192)==-1&&errno==EBADF);assert(ftruncate(4,0)==-1);
   assert(!fstat(4,&st)&&st.st_size==192&&(st.st_mode&07777)==0400&&!st.st_nlink);
   assert(fcntl(5,F_GETFD)==-1&&errno==EBADF);
   int ns=open("/proc/self/ns/time",O_RDONLY|O_CLOEXEC);assert(ns==5&&!fstat(ns,&st));
   assert(get(output.bytes+136,8)==(uint64_t)st.st_dev&&get(output.bytes+144,8)==st.st_ino);assert(!close(ns));
   for(unsigned i=44;i<48;i++)assert(!output.bytes[i]);
   for(unsigned i=132;i<136;i++)assert(!output.bytes[i]);
   for(unsigned i=152;i<192;i++)assert(!output.bytes[i]);
   assert(!memcmp(output.bytes+48,pin.address,16)&&!memcmp(output.bytes+80,pin.scope,32));
   struct stat before;assert(!fstat(4,&before));
   struct imortal_admission_capsule_pin_v1 enrolled={.device=(uint64_t)before.st_dev,.inode=before.st_ino,.expected=output};
   struct reader_context rc={.mode=mode};struct imortal_admission_capsule_v1 decoded;memset(&decoded,0xff,sizeof(decoded));
   if(mode==25)enrolled.inode++;
   if(mode==26)enrolled.expected.bytes[80]^=1;
   if(mode==31)assert(!fcntl(4,F_SETFD,0));
   if(mode==32){int path=open("/proc/self/fd/4",O_PATH|O_CLOEXEC);assert(path==5&&dup3(path,4,O_CLOEXEC)==4&&!close(path));}
   if(mode==36)assert(lseek(4,17,SEEK_SET)==17);
   if(mode==37)deny_syscall(SYS_pread64);
   if(mode==38)enrolled.device++;
   if(mode==39)deny_syscall(SYS_fstatfs);
   if(mode==35){assert(!imortal_admission_read_capsule_once_v1(&enrolled,reader_current,&rc,(struct imortal_admission_capsule_v1 *)&enrolled));assert(rc.calls==0);}
   else {
    int read_good=imortal_admission_read_capsule_once_v1(&enrolled,mode==33?NULL:reader_current,&rc,&decoded);
    int read_expected=mode<24||mode==24||mode==29||mode==36;assert(read_good==read_expected);
    if(read_expected){assert(rc.calls==2&&!memcmp(decoded.bytes,output.bytes,192));}
    else {for(unsigned i=0;i<192;i++)assert(!decoded.bytes[i]);}
    unsigned read_calls=rc.calls;assert(!imortal_admission_read_capsule_once_v1(&enrolled,reader_current,&rc,&decoded)&&rc.calls==read_calls);
   }
   assert(!fstat(4,&st)&&st.st_dev==before.st_dev&&st.st_ino==before.st_ino);
   if(mode==36)assert(lseek(4,0,SEEK_CUR)==17);
   if(mode==30)assert(fcntl(5,F_GETFD)>=0);
   assert(send(3,output.bytes,192,MSG_NOSIGNAL)==192);
   unsigned calls=context.handoff_calls;assert(!imortal_admission_accept_map_once_v1(&pin,listener_current,handoff_current,&context,&output)&&context.handoff_calls==calls);
   assert(fcntl(3,F_GETFD)>=0&&fcntl(4,F_GETFD)>=0);
  }else{
   for(unsigned i=0;i<sizeof(output.bytes);i++)assert(!output.bytes[i]);
   assert(fcntl(3,F_GETFD)>=0);assert(fcntl(4,F_GETFD)==-1&&errno==EBADF);
   if(mode==7||mode==8)assert(fcntl(5,F_GETFD)>=0);
   else assert(fcntl(5,F_GETFD)==-1&&errno==EBADF);
   assert(fcntl(6,F_GETFD)==-1&&errno==EBADF);assert(fcntl(7,F_GETFD)==-1&&errno==EBADF);
  }
  _exit(0);
 }
 assert(!close(listener));int status;assert(waitpid(child,&status,0)==child);
 int fatal=mode==5||mode==9||mode==12||mode==16||mode==17||mode==23;
 if(!WIFEXITED(status)||WEXITSTATUS(status)!=(fatal?126:0))fprintf(stderr,"mapping case %u child status %d\n",mode,status);
 assert(WIFEXITED(status)&&WEXITSTATUS(status)==(fatal?126:0));
 if(mode==0||mode==1||mode==6||mode>=24){
  uint8_t capsule[192];assert(recv(client,capsule,192,MSG_WAITALL)==192);assert(!memcmp(capsule,"IMAH0001",8)&&get(capsule+128,4)==(uint32_t)child);
  struct sockaddr_storage own={0};socklen_t size=sizeof(own);assert(!getsockname(client,(struct sockaddr *)&own,&size));
  unsigned port=family==AF_INET?ntohs(((struct sockaddr_in *)&own)->sin_port):ntohs(((struct sockaddr_in6 *)&own)->sin6_port);
  assert(get(capsule+40,4)==port);
  const void *ip=family==AF_INET?(const void *)&((struct sockaddr_in *)&own)->sin_addr:(const void *)&((struct sockaddr_in6 *)&own)->sin6_addr;
  assert(!memcmp(capsule+64,ip,family==AF_INET?4:16));
 }
 assert(!close(client));puts("{\"passed\":true}");return 0;
}
