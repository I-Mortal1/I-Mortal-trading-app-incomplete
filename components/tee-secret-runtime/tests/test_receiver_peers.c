#define _GNU_SOURCE
#include "receiver_peers.h"
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
static pid_t connect_peer(int target,unsigned role){
 int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);assert(listener==target);
 struct sockaddr_un address={.sun_family=AF_UNIX};
 int count=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"imortal-public-peer-%ld-%u",(long)getpid(),role);assert(count>0);
 socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)count);
 assert(!bind(listener,(struct sockaddr *)&address,length)&&!listen(listener,1));
 pid_t parent=getpid(),child=fork();assert(child>=0);
 if(!child){
  assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);
  for(int fd=3;fd<64;fd++)close(fd);
  int client=socket(AF_UNIX,SOCK_STREAM,0);assert(client==3);
  assert(!connect(client,(struct sockaddr *)&address,length));
  char byte;ssize_t got=read(client,&byte,1);(void)got;_exit(0);
 }
 int accepted=accept4(listener,NULL,NULL,0);assert(accepted==target+1);
 close(listener);assert(dup2(accepted,target)==target);close(accepted);return child;
}
int main(int argc,char **argv){
 assert(argc==2&&geteuid()!=0);unsigned mode=(unsigned)atoi(argv[1]);
 assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==3);assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==4);
 pid_t peers[2]={connect_peer(5,1),connect_peer(6,2)};
 struct imortal_receiver_peers profile={.version=1,.workload={1},.policy={2},.peers={
  {.role=1,.creator_pid=peers[0],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={3}},
  {.role=2,.creator_pid=peers[1],.creator_uid=getuid(),.creator_gid=getgid(),.role_binding={4}}}};
 if(mode==1)profile.version=0;
 if(mode==2)memset(profile.workload,0,32);
 if(mode==3)memset(profile.policy,0,32);
 if(mode==4)profile.peers[0].role=2;
 if(mode==5)profile.peers[0].creator_pid+=500;
 if(mode==6)profile.peers[0].creator_uid++;
 if(mode==7)profile.peers[0].creator_gid++;
 if(mode==8)profile.peers[0].creator_pid=peers[1];
 if(mode==9)memset(profile.peers[0].role_binding,0,32);
 if(mode==10)memcpy(profile.peers[0].role_binding,profile.peers[1].role_binding,32);
 if(mode==11)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==7);
 if(mode==12)assert(!fcntl(5,F_SETFD,FD_CLOEXEC));
 if(mode==13){close(5);assert(open("/dev/null",O_RDWR)==5);}
 if(mode==14)assert(dup2(5,6)==6);
 if(mode==15){assert(!kill(peers[0],SIGKILL));assert(waitpid(peers[0],NULL,0)==peers[0]);peers[0]=-1;}
 if(mode==19)profile.peers[0].creator_uid=0;
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=7);
 for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);
 close(null);
 if(mode==16)assert(dup2(5,1)==1);
 uint8_t digest[32];memset(digest,255,32);
 int accepted=imortal_receiver_peers_check(mode==17?NULL:&profile,mode==18?NULL:digest);
 assert(accepted==(mode==0||mode==20));
 if(accepted){
  uint8_t repeat[32];assert(imortal_receiver_peers_check(&profile,repeat)&&!memcmp(digest,repeat,32));
  if(mode==20){profile.policy[0]^=1;assert(imortal_receiver_peers_check(&profile,repeat)&&memcmp(digest,repeat,32));}
 }else if(mode!=18){uint8_t zero[32]={0};assert(!memcmp(digest,zero,32));}
 for(unsigned i=0;i<2;i++)if(peers[i]>0){assert(!kill(peers[i],SIGKILL));assert(waitpid(peers[i],NULL,0)==peers[i]);}
 return 0;
}
