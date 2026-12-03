#define _GNU_SOURCE
#include "receiver_supervisor.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
static int reap_fault;
int __real_waitid(idtype_t,id_t,siginfo_t *,int);
int __wrap_waitid(idtype_t type,id_t id,siginfo_t *status,int flags){
 if(reap_fault&&!(flags&WNOWAIT)){errno=EAGAIN;return -1;}
 return __real_waitid(type,id,status,flags);
}
struct context {unsigned mode;uint8_t *original_pin;};
static int child_prepare(void *opaque){
 struct context *context=opaque;if(context->mode==17)for(;;)pause();
 close(8);if(context->mode!=7)close(9);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=7);
 for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
 close(null);return context->mode==6?0:1;
}
static int parent_prepare(void *opaque){
 struct context *context=opaque;for(int fd=3;fd<=6;fd++)close(fd);
 if(context->mode==15)memset(context->original_pin,0,32);
 return context->mode==5?0:1;
}
static void digest(int fd,uint8_t hash[32]){
 EVP_MD_CTX *ctx=EVP_MD_CTX_new();assert(ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1);
 unsigned char bytes[16384];unsigned length=0;off_t at=0;ssize_t amount;
 while((amount=pread(fd,bytes,sizeof(bytes),at))>0){assert(EVP_DigestUpdate(ctx,bytes,(size_t)amount)==1);at+=amount;}
 assert(!amount&&EVP_DigestFinal_ex(ctx,hash,&length)==1&&length==32);EVP_MD_CTX_free(ctx);
}
int main(int argc,char **argv){
 assert(argc==3);unsigned mode=(unsigned)atoi(argv[2]);
 assert(signal(SIGPIPE,mode==12?SIG_DFL:SIG_IGN)!=SIG_ERR);
 int source=open(argv[1],O_RDONLY|O_CLOEXEC);assert(source==3);
 int binary=memfd_create("public-node",MFD_CLOEXEC|MFD_ALLOW_SEALING);assert(binary==4);
 unsigned char bytes[16384];ssize_t amount;
 while((amount=read(source,bytes,sizeof(bytes)))>0)assert(write(binary,bytes,(size_t)amount)==amount);
 assert(!amount);close(source);assert(dup3(binary,3,O_CLOEXEC)==3);close(binary);
 int script=memfd_create("public-bootstrap",MFD_ALLOW_SEALING);assert(script==4);
 const char *text=mode==2?"process.exit(2);":mode==1||mode==16?"setInterval(()=>{},1000);":"if(Object.keys(process.env).length)process.exit(90);process.exit(0);";
 assert(write(script,text,strlen(text))==(ssize_t)strlen(text));
 uint8_t exe[32],boot[32];digest(3,exe);digest(4,boot);
 const int seals=F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK;
 assert(!fcntl(3,F_ADD_SEALS,seals)&&!fcntl(4,F_ADD_SEALS,seals));
 int message[2],authority[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,message));assert(message[0]==5&&message[1]==6);
 assert(!socketpair(AF_UNIX,SOCK_STREAM,0,authority));assert(authority[0]==7&&authority[1]==8);
 assert(fcntl(6,F_DUPFD,9)==9);close(6);assert(dup2(7,6)==6);close(7);
 if(mode==3)exe[0]^=1;
 if(mode==4)boot[0]^=1;
 if(mode==9)memset(exe,0,32);
 struct imortal_receiver_supervision state={0};if(mode==13)state.used=1;
 struct context context={mode,exe};reap_fault=mode==16;
 unsigned timeout=mode==10?249:mode==11?60001:mode==14?60000:mode==1||mode==16||mode==17?250:10000;
 int result=imortal_receiver_supervise(&state,timeout,exe,boot,mode==18?NULL:child_prepare,mode==8?NULL:parent_prepare,&context);
 reap_fault=0;
 int success=mode==0||mode==14||mode==15;assert(result==success&&state.completed==(unsigned)success&&state.used==1);
 if(mode==1||mode==16||mode==17)assert(state.retirement.kill_requested);
 if(mode==16)assert(state.child.pid>0&&!state.retirement.reaped&&state.child.pidfd>=3&&state.child.bootstrap>=3);
 if(state.child.pid>0&&!state.retirement.reaped){
  struct pollfd ready={.fd=state.child.pidfd,.events=POLLIN};assert(poll(&ready,1,3000)==1);
  siginfo_t status={0};assert(!__real_waitid(P_PIDFD,(id_t)state.child.pidfd,&status,WEXITED|WNOHANG)&&status.si_pid);
  close(state.child.pidfd);close(state.child.bootstrap);
 }else if(state.child.pid>0)assert(state.child.pidfd==-1&&state.child.bootstrap==-1);
 struct imortal_receiver_supervision snapshot=state;
 assert(!imortal_receiver_supervise(&state,250,exe,boot,child_prepare,parent_prepare,&context));
 assert(!memcmp(&snapshot,&state,sizeof(state)));return 0;
}
