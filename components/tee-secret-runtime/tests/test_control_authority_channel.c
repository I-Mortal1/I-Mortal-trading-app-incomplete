#define _GNU_SOURCE
#include "control_authority_channel.h"
#include <assert.h>
#include <fcntl.h>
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
static struct imortal_control_authority_channel profile;static int result;
static void *foreign(void *p){(void)p;result=imortal_control_authority_channel_check(&profile);return NULL;}
int main(int argc,char **argv){
 assert(argc==2);unsigned mode=(unsigned)atoi(argv[1]);int sockets[2];
 assert(!socketpair(AF_UNIX,(mode==4?SOCK_STREAM:SOCK_SEQPACKET)|SOCK_CLOEXEC|SOCK_NONBLOCK,0,sockets));
 if(mode!=3){int one=1;assert(!setsockopt(sockets[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));}
 struct timeval t={.tv_sec=1,.tv_usec=0};assert(!setsockopt(sockets[0],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(sockets[0],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));
 if(mode==12)assert(send(sockets[1],"PUBLIC",6,0)==6);
 if(mode==11)assert(!shutdown(sockets[1],SHUT_RDWR));
 pid_t creator=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(dup2(sockets[0],10)==10);assert(!fcntl(10,F_SETFD,FD_CLOEXEC));
  if(mode!=14)assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
  struct stat st;assert(!fstat(10,&st));profile=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)creator,.creator_uid=geteuid(),.creator_gid=getegid(),.device=st.st_dev,.inode=st.st_ino};memset(profile.scope_binding,1,32);
  switch(mode){case 1:profile.inode++;break;case 2:profile.creator_pid++;break;case 5:assert(!fcntl(10,F_SETFD,0));break;case 6:assert(!fcntl(10,F_SETFL,fcntl(10,F_GETFL)&~O_NONBLOCK));break;case 7:profile.timeout_ms=500;break;case 8:profile.timeout_ms=0;break;case 9:profile.version=1;break;case 10:memset(profile.scope_binding,0,32);break;case 15:close(10);break;case 16:profile.role=2;break;case 17:profile.creator_uid++;break;case 18:profile.creator_gid++;break;case 19:profile.device++;break;default:break;}
  int descriptor_flags=fcntl(10,F_GETFD),status_flags=fcntl(10,F_GETFL);
  if(mode==13){pthread_t thread;assert(!pthread_create(&thread,NULL,foreign,NULL));assert(!pthread_join(thread,NULL));}
  else result=imortal_control_authority_channel_check(&profile);
  assert(result==(mode==0||mode==12));assert(descriptor_flags==fcntl(10,F_GETFD)&&status_flags==fcntl(10,F_GETFL));assert(!imortal_control_authority_channel_check(NULL));
  if(mode==12){char bytes[7]={0};assert(recv(10,bytes,7,MSG_DONTWAIT)==6&&!memcmp(bytes,"PUBLIC",6));}
  _exit(0);
 }
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);close(sockets[0]);close(sockets[1]);puts("PASS");return 0;
}
