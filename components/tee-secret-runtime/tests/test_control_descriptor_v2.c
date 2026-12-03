#define _GNU_SOURCE
#include "control_descriptor_v2.h"
#include "control_authority_guarded.h"
#include "runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc,char **argv){
 assert(argc==2);unsigned mode=(unsigned)atoi(argv[1]);int endpoints[5],peers[5];struct imortal_control_descriptor_v2 profile={.version=2};profile.services[0]=profile.services[1]=mode==2?IMORTAL_CONTROL_SEQPACKET:IMORTAL_CONTROL_STREAM;
 for(unsigned i=0;i<5;i++){
  int kind=i<2||i==4?SOCK_SEQPACKET:mode==2?SOCK_SEQPACKET:SOCK_STREAM;if(mode==12&&i==0)kind=SOCK_STREAM;
  int pair[2];assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC|(i==4?SOCK_NONBLOCK:0),0,pair));
  if(kind==SOCK_SEQPACKET){int one=1;assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));}
  if(i==4){struct timeval t={1,0};assert(!setsockopt(pair[0],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(pair[0],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}
  endpoints[i]=fcntl(pair[0],F_DUPFD_CLOEXEC,20);peers[i]=fcntl(pair[1],F_DUPFD_CLOEXEC,20);assert(endpoints[i]>=20&&peers[i]>=20);close(pair[0]);close(pair[1]);
  struct stat st;assert(!fstat(endpoints[i],&st));
  if(i<4){profile.existing[i]=(struct imortal_receiver_result_channel){.version=1,.creator_pid=getpid(),.actor_pid=getpid(),.creator_uid=geteuid(),.actor_uid=geteuid(),.creator_gid=getegid(),.actor_gid=getegid(),.device=st.st_dev,.inode=st.st_ino};memset(profile.existing[i].binding,i<2?7:(int)i+7,32);}
  else{profile.authority=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=geteuid(),.creator_gid=getegid(),.device=st.st_dev,.inode=st.st_ino};memset(profile.authority.scope_binding,11,32);}
 }
 if(mode==24)assert(send(peers[0],"PUBLIC",6,0)==6);
 volatile unsigned *checkpoint=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(checkpoint!=MAP_FAILED);*checkpoint=0;
 pid_t child=fork();assert(child>=0);
 if(!child){
  const int fixed[]={3,4,5,6,10};for(unsigned i=0;i<5;i++)assert(dup3(endpoints[i],fixed[i],O_CLOEXEC)==fixed[i]);for(unsigned i=0;i<5;i++){close(endpoints[i]);close(peers[i]);}
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=0);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);if(null>2)close(null);*checkpoint=1;
  switch(mode){
   case 1:assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==7);break;
   case 4:profile.existing[0].version=2;break;case 5:profile.version=1;break;case 6:profile.existing[0].creator_pid++;break;
   case 7:profile.existing[1].creator_uid++;break;case 8:profile.existing[0].actor_pid=getpid();break;case 9:profile.existing[1].binding[0]^=1;break;
   case 10:profile.services[0]=(enum imortal_control_channel_kind)3;break;case 11:profile.services[0]=IMORTAL_CONTROL_SEQPACKET;break;
   case 13:{int zero=0;assert(!setsockopt(4,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));break;}
   case 14:assert(!fcntl(3,F_SETFD,0));break;case 15:assert(dup3(3,4,O_CLOEXEC)==4);profile.existing[1]=profile.existing[0];break;
   case 16:{assert(dup3(3,10,O_CLOEXEC)==10);assert(!fcntl(10,F_SETFL,fcntl(10,F_GETFL)|O_NONBLOCK));struct timeval t={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));profile.authority.device=profile.existing[0].device;profile.authority.inode=profile.existing[0].inode;break;}
   case 17:close(6);break;case 18:memset(profile.authority.scope_binding,0,32);break;case 19:profile.authority.creator_uid++;break;
   case 20:assert(!fcntl(10,F_SETFL,fcntl(10,F_GETFL)&~O_NONBLOCK));break;case 21:profile.authority.timeout_ms=500;break;
   case 22:{int zero=0;assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));break;}
   case 23:{int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=7&&dup3(fd,9,O_CLOEXEC)==9);if(fd!=9)close(fd);break;}
   case 25:profile.authority.role=2;break;case 26:assert(!fcntl(10,F_SETFD,0));break;case 27:profile.authority.creator_gid++;break;
   case 28:profile.existing[2].creator_pid=getpid();break;case 29:memset(profile.existing[2].binding,0,32);break;case 30:profile.existing[3].actor_uid=0;break;case 31:profile.existing[3].actor_gid=0;break;default:break;
  }
  int flags[16],status_flags[16];for(int fd=0;fd<16;fd++){flags[fd]=fcntl(fd,F_GETFD);status_flags[fd]=fcntl(fd,F_GETFL);}
  assert(imortal_runtime_guard_init()==0);*checkpoint=2;
  assert(mode==3?imortal_control_authority_guarded_lock():imortal_control_authority_guarded_lock_v2());*checkpoint=3;
  int actual=imortal_control_descriptor_v2_check(&profile);*checkpoint=4;assert(actual==(mode==0||mode==2||mode==24));
  assert(!imortal_control_descriptor_v2_check(NULL));for(int fd=0;fd<16;fd++)assert(flags[fd]==fcntl(fd,F_GETFD)&&status_flags[fd]==fcntl(fd,F_GETFL));
  const int legacy[]={3,4,5,6};assert(imortal_runtime_guard_inherited_descriptors(legacy,4)==-1);
  errno=0;assert(open("/proc/self/environ",O_RDONLY)==-1&&errno==EACCES);
  if(mode==24){char bytes[6];assert(recv(3,bytes,6,MSG_PEEK|MSG_DONTWAIT)==6&&!memcmp(bytes,"PUBLIC",6));}
  *checkpoint=0xd1;_exit(0);
 }
 int status;assert(waitpid(child,&status,0)==child);if(!WIFEXITED(status)||WEXITSTATUS(status)!=0||*checkpoint!=0xd1){fprintf(stderr,"DESCRIPTOR_CASE_FAILED mode=%u checkpoint=%u status=%d\n",mode,*checkpoint,status);return 1;}
 for(unsigned i=0;i<5;i++){close(endpoints[i]);close(peers[i]);}assert(!munmap((void *)checkpoint,4096));puts("PASS");return 0;
}
