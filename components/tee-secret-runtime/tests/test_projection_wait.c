#define _GNU_SOURCE
#include "projection_wait.h"
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
struct fixture {int mode;struct imortal_projection_wait *state;};
static int current(struct imortal_receiver_result_channel c,struct imortal_receiver_result_claim q,void *context){
 (void)c;(void)q;struct fixture *f=context;
 if(f->mode==3)return 0;
 if(f->mode==15)assert(imortal_projection_wait_step(f->state)==-1);
 if(f->mode==17){close(7);return 1;}
 return 1;
}
int main(int argc,char **argv){
 assert(argc==2);int mode=atoi(argv[1]);assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 for(int i=3;i<=6;i++)assert(open("/dev/null",O_RDWR|O_CLOEXEC)==i);
 int pair[2];assert(!socketpair(AF_UNIX,mode==8?SOCK_STREAM:SOCK_SEQPACKET,0,pair)&&pair[0]==7&&pair[1]==8);
 int pass=mode!=9;assert(!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&pass,sizeof(pass)));assert(!fcntl(7,F_SETFD,mode==7?0:FD_CLOEXEC));
 struct stat st;assert(!fstat(7,&st));struct imortal_receiver_result_channel channel={.version=1,.creator_pid=getpid(),.actor_pid=getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.actor_uid=getuid(),.actor_gid=getgid(),.device=st.st_dev,.inode=st.st_ino,.binding={1}};
 struct imortal_receiver_result_claim claim={.channel_binding={1}};
 pid_t child=fork();assert(child>=0);
 if(child){
  close(7);for(int i=3;i<=6;i++)close(i);
  if(mode!=2&&mode!=17){usleep(mode==1?0:30000);(void)send(8,"Q",1,MSG_NOSIGNAL);}
  int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);close(8);return 0;
 }
 if(mode!=10)close(8);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=8);for(int i=0;i<3;i++)assert(dup2(null,i)==i);close(null);
 if(mode==11)assert(dup2(7,1)==1);
 if(mode==5)channel.creator_pid++;
 if(mode==6)channel.inode++;
 if(mode==12)claim.channel_binding[0]++;
 struct imortal_projection_wait state={0};struct fixture fixture={mode,&state};
 int begun=imortal_projection_wait_begin(&state,mode==4?249:250,&channel,&claim,mode==13?NULL:current,&fixture);
 int denied=(mode>=3&&mode<=13)||mode==17;
 if(denied){assert(!begun);_exit(0);}
 assert(begun);
 if(mode==14)assert(!imortal_projection_wait_begin(&state,250,&channel,&claim,current,&fixture));
 if(mode==16){channel.inode++;channel.creator_pid++;claim.channel_binding[0]++;}
 int result=0;
 for(unsigned step=0;step<1000&&!result;step++){result=imortal_projection_wait_step(&state);if(!result)usleep(1000);}
 assert(result==(mode==2?-1:1));assert(imortal_projection_wait_step(&state)==-1);
 if(result==1){char byte;assert(recv(7,&byte,1,MSG_DONTWAIT)==1&&byte=='Q');}
 _exit(0);
}
