#define _GNU_SOURCE
#include "control_authority_exchange.h"
#include "exchange_public_key.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static unsigned mode,clocks,current_calls;
static struct imortal_control_authority_exchange state;
static struct imortal_control_approval_profile original;
static struct imortal_control_authority_channel channel;
static struct imortal_control_authority_ports ports;
static unsigned sends;
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *p,size_t n,int flags){
 sends++;assert(fd==10&&n==132&&flags==(MSG_DONTWAIT|MSG_NOSIGNAL));
 if(mode==26){uint64_t expires=9;assert(imortal_control_authority_exchange_step(&state,&expires)==-1&&expires==0);errno=EAGAIN;return -1;}
 if(mode==22)return 1;
 if(mode==23&&sends==1){errno=EAGAIN;return -1;}
 if(mode==24||mode==25){errno=mode==24?EINTR:ECONNRESET;return -1;}
 return __real_send(fd,p,n,flags);
}
static int clock_port(uint64_t *out,void *context){(void)context;clocks++;*out=1000000;if(mode==10&&clocks>=2)*out=999999;return 1;}
static int current_port(struct imortal_control_approval_profile p,const unsigned char r[132],void *context){
 (void)p;(void)r;(void)context;current_calls++;
 if(mode==7||(mode==8&&current_calls>=2)||(mode==20&&current_calls>=3))return 0;
 if(mode==9){memset(&original,0,sizeof(original));memset(&channel,0,sizeof(channel));memset(&ports,0,sizeof(ports));}
 if(mode==17){uint64_t expires=9;assert(imortal_control_authority_exchange_step(&state,&expires)==-1&&expires==0);}
 return 1;
}
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(!fcntl(10,F_SETFD,FD_CLOEXEC));assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 struct stat st;assert(!fstat(10,&st));channel=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getppid(),.creator_uid=geteuid(),.creator_gid=getegid(),.device=st.st_dev,.inode=st.st_ino};memset(channel.scope_binding,3,32);
 memcpy(original.public_key_der,exchange_public_key,91);assert(SHA256(exchange_public_key,91,original.authority_sha256));memset(original.channel_key_sha256,2,32);memset(original.channel_binding_sha256,3,32);original.epoch=1;original.actor_pid=(unsigned)getpid();original.actor_uid=geteuid();original.creator_pid=(unsigned)getppid();original.creator_uid=geteuid();
 struct imortal_control_admission a;memset(&a,1,sizeof(a));a.root.role=3;a.root.uid=geteuid();a.root.gid=getegid();a.actor_pid=original.actor_pid;a.creator_pid=original.creator_pid;a.creator_uid=original.creator_uid;a.process_start_ticks=1;a.epoch=1;a.total_ms=1000;a.startup_ms=250;memcpy(a.channel_binding,original.channel_binding_sha256,32);
 ports=(struct imortal_control_authority_ports){clock_port,current_port,NULL};if(mode==16)ports.current=NULL;
 int staged=imortal_control_authority_exchange_begin(&state,&a,&original,&channel,(unsigned)getppid()+(mode==11?100000:0),geteuid(),getegid(),mode==15?3:1,&ports);
 assert(staged==(mode!=7&&mode!=10&&mode!=15&&mode!=16&&mode!=17));
 if(mode==13)state.started.tv_sec-=6;
 if(mode==14){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=0&&dup2(fd,10)==10);if(fd!=10)close(fd);}
 int result=-1;uint64_t expires=0;unsigned pending=0;
 if(staged)for(unsigned i=0;i<1024;i++){result=imortal_control_authority_exchange_step(&state,&expires);if(result)break;pending++;struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
 int valid=mode==0||mode==9||mode==12||mode==19||mode==23;assert((result==1)==valid);assert((expires!=0)==valid);
 if(mode==23)assert(sends==2);else assert(sends<=1);
 if(mode==8)assert(current_calls==2);
 if(mode==20)assert(current_calls==3);
 assert(imortal_control_authority_exchange_step(&state,&expires)==-1&&expires==0);
 assert(!imortal_control_authority_exchange_begin(&state,&a,&original,&channel,(unsigned)getppid(),geteuid(),getegid(),1,&ports));
 printf("{\"passed\":true,\"staged\":%s,\"pending\":%u,\"current_calls\":%u}\n",staged?"true":"false",pending,current_calls);return 0;
}
