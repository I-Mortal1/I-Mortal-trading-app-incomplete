#define _GNU_SOURCE
/* I_Mortal real fixed FD10 sockets/aliases; no approval or signing. */
#include "receiver_staged_authority_v2.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
static _Atomic unsigned thread_ready,thread_stop;
static void *worker(void *p){(void)p;atomic_store(&thread_ready,1);while(!atomic_load(&thread_stop))usleep(1000);return NULL;}
int main(int argc,char **argv){assert(argc==2);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<28);if(mode!=22)assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 int pair[2];assert(!socketpair(AF_UNIX,(mode==12?SOCK_STREAM:SOCK_SEQPACKET)|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));assert(dup3(pair[0],10,O_CLOEXEC)==10);close(pair[0]);int one=1;struct timeval timeout={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));struct stat st;assert(!fstat(10,&st));struct imortal_control_authority_channel pin={.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getpid(),.creator_uid=getuid(),.creator_gid=getgid(),.device=st.st_dev,.inode=st.st_ino,.scope_binding={9}};
 if(mode==25)assert(send(pair[1],"PUBLIC",6,MSG_NOSIGNAL)==6);
 pid_t child=fork();assert(child>=0);if(!child){close(pair[1]);unsigned role=mode<3?mode+1:mode==15?1:3;struct imortal_receiver_staged_authority_v2 state={0};
 if(mode==3)assert(dup3(10,11,O_CLOEXEC)==11);
 if(mode==6)pin.version=1;
 if(mode==7)memset(pin.scope_binding,0,32);
 if(mode==8)pin.creator_pid++;
 if(mode==9)pin.timeout_ms=500;
 if(mode==10)pin.inode++;
 if(mode==11)assert(!fcntl(10,F_SETFD,0));
 if(mode==13){int zero=0;assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));}
 pthread_t thread={0};if(mode==23){assert(!pthread_create(&thread,NULL,worker,NULL));while(!atomic_load(&thread_ready))usleep(1000);}
 int prepared=imortal_receiver_staged_authority_v2_prepare(mode==4?NULL:&state,mode==5?4:role,mode==14?NULL:&pin);
 unsigned expected=mode<3||(mode>=15&&mode<=21)||mode>=24;assert(prepared==(int)expected);
 if(mode==23){atomic_store(&thread_stop,1);assert(!pthread_join(thread,NULL));}
 if(prepared){
  assert(role==3?fcntl(10,F_GETFD)==FD_CLOEXEC:fcntl(10,F_GETFD)<0);
  if(mode==15)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=3&&dup3(3,10,O_CLOEXEC)==10);
  if(mode==16)assert(dup3(10,11,O_CLOEXEC)==11);
  if(mode==17){struct timeval t={0,500000};assert(!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}
  if(mode==18)assert(!fcntl(10,F_SETFD,0));
  if(mode==19)assert(!imortal_receiver_staged_authority_v2_finish(NULL));
  if(mode==20)assert(!imortal_receiver_staged_authority_v2_prepare(&state,role,&pin));
  if(mode==24){pid_t other=fork();assert(other>=0);if(!other)_exit(imortal_receiver_staged_authority_v2_finish(&state)?1:0);int status;assert(waitpid(other,&status,0)==other&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
  if(mode==26)assert(!shutdown(10,SHUT_RDWR));
  if(mode==27)state.role=0;
  unsigned good=mode<3||(mode>=19&&mode<=21)||mode==24||mode==25;assert(imortal_receiver_staged_authority_v2_check(&state)==(int)good);assert(imortal_receiver_staged_authority_v2_check(&state)==(int)good);int finished=imortal_receiver_staged_authority_v2_finish(&state);assert(finished==(int)good);
  if(good){assert(role==3?fcntl(10,F_GETFD)==0:fcntl(10,F_GETFD)<0);}
  if(mode==25){char bytes[6];assert(recv(10,bytes,6,MSG_PEEK|MSG_DONTWAIT)==6&&!memcmp(bytes,"PUBLIC",6));}
  assert(!imortal_receiver_staged_authority_v2_check(&state));assert(!imortal_receiver_staged_authority_v2_finish(&state));
 }else assert(!imortal_receiver_staged_authority_v2_finish(&state));
 assert(!imortal_receiver_staged_authority_v2_prepare(mode==4?NULL:&state,role,&pin));_exit(0);}
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);close(pair[1]);close(10);return 0;}
