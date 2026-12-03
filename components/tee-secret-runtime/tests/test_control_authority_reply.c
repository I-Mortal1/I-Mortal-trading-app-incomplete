#define _GNU_SOURCE
#include "control_authority_reply.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
static void put(unsigned char *p,unsigned v){for(unsigned i=0;i<4;i++)p[3-i]=(unsigned char)(v>>(8*i));}
static void request(unsigned char r[132],pid_t actor,pid_t creator){memset(r,0,132);memcpy(r,"IMHCQ001",8);r[15]=1;r[19]=1;memset(r+20,3,32);put(r+52,(unsigned)actor);put(r+56,geteuid());put(r+60,(unsigned)creator);put(r+64,geteuid());memset(r+68,5,32);memset(r+100,6,32);}
static void publish(int fd,pid_t actor,pid_t creator,unsigned mode){
 if(mode==9){assert(!shutdown(fd,SHUT_WR));return;}
 unsigned char r[132],reply[121]={0};request(r,actor,creator);memcpy(reply,"IMHCR001",8);assert(SHA256(r,132,reply+8));if(mode==4)reply[8]^=1;if(mode==7)reply[0]='X';
 if(mode==8||mode==17){
  int null=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(null>=0);unsigned count=mode==8?1:32;unsigned char control[CMSG_SPACE(32*sizeof(int))]={0};struct iovec io={reply,120};struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));int *fds=(int *)CMSG_DATA(c);for(unsigned i=0;i<count;i++)fds[i]=null;assert(sendmsg(fd,&msg,MSG_NOSIGNAL)==120);close(null);return;
 }
 size_t size=mode==5?119:mode==6?121:120;assert(send(fd,reply,size,MSG_NOSIGNAL)==(ssize_t)size);if(mode==18)assert(send(fd,reply,120,MSG_NOSIGNAL)==120);
}
static struct imortal_control_authority_reply state;static unsigned char output[120];static int result;
static void *foreign(void *p){(void)p;result=imortal_control_authority_reply_step(&state,output);return NULL;}
int main(int argc,char **argv){
 assert(argc==2);unsigned mode=(unsigned)atoi(argv[1]);int pair[2],pipefd[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));assert(!pipe(pipefd));
 int one=1;if(mode!=15)assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));struct timeval timeout={1,0};assert(!setsockopt(pair[0],SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));assert(!setsockopt(pair[0],SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));
 pid_t creator=getpid(),child=fork();assert(child>=0);
 if(!child){
  pid_t writer;assert(read(pipefd[0],&writer,sizeof(writer))==sizeof(writer));assert(dup2(pair[0],10)==10);assert(!fcntl(10,F_SETFD,FD_CLOEXEC));assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
  struct stat st;assert(!fstat(10,&st));struct imortal_control_authority_channel profile={.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)creator,.creator_uid=geteuid(),.creator_gid=getegid(),.device=st.st_dev,.inode=st.st_ino};memset(profile.scope_binding,3,32);if(mode==3)profile.creator_pid++;
  unsigned char r[132];request(r,getpid(),creator);if(mode==10)memset(r+100,0,32);if(mode==11)r[20]^=1;
  int began=imortal_control_authority_reply_begin(&state,&profile,(unsigned)writer,geteuid()+(mode==13?1:0),getegid()+(mode==19?1:0),r);
  int expect_begin=mode!=3&&mode!=9&&mode!=10&&mode!=11&&mode!=15;assert(began==expect_begin);
  if(mode==12)state.started.tv_sec-=6;
  if(mode==14)close(10);
  int before[96];for(int fd=3;fd<96;fd++)before[fd]=fcntl(fd,F_GETFD);
  result=-1;if(began){
   if(mode==16){pthread_t t;assert(!pthread_create(&t,NULL,foreign,NULL));assert(!pthread_join(t,NULL));}
   else for(unsigned i=0;i<1024;i++){result=imortal_control_authority_reply_step(&state,output);if(result)break;struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
  }
  int valid=mode==0||mode==2||mode==18;assert((result==1)==valid);unsigned char zero[120]={0};if(!valid)assert(!memcmp(output,zero,120));
  for(int fd=3;fd<96;fd++)assert(before[fd]==fcntl(fd,F_GETFD));
  assert(imortal_control_authority_reply_step(&state,output)==-1&&!memcmp(output,zero,120));
  if(mode==18){unsigned char queued[120];assert(recv(10,queued,120,MSG_PEEK|MSG_DONTWAIT)==120);}
  _exit(0);
 }
 pid_t writer=creator,sibling=-1;if(mode==1||mode==2){sibling=fork();assert(sibling>=0);if(!sibling){publish(pair[1],child,creator,mode);_exit(0);}if(mode==2)writer=sibling;}
 assert(write(pipefd[1],&writer,sizeof(writer))==sizeof(writer));if(sibling<0)publish(pair[1],child,creator,mode);
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);if(sibling>0)assert(waitpid(sibling,&status,0)==sibling&&WIFEXITED(status)&&WEXITSTATUS(status)==0);puts("PASS");return 0;
}
