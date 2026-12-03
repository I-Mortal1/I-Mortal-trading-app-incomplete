#define _GNU_SOURCE
#include "control_authority_context.h"
#include "runtime_guard.h"
#include "exchange_public_key.h"
#include <assert.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/syscall.h>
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
static unsigned sends;static struct imortal_control_authority_context prepared;
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *p,size_t n,int flags){
 sends++;assert(fd==10&&n==132&&flags==(MSG_DONTWAIT|MSG_NOSIGNAL));
 if(mode==22)return 1;
 if(mode==23&&sends==1){errno=EAGAIN;return -1;}
 if(mode==24||mode==25){errno=mode==24?EINTR:ECONNRESET;return -1;}
 return __real_send(fd,p,n,flags);
}
static int clock_port(uint64_t *out,void *context){(void)context;clocks++;*out=1000000;if(mode==10&&clocks>=2)*out=999999;return 1;}
static int current_port(struct imortal_control_approval_profile p,const unsigned char r[132],void *context){
 (void)p;(void)r;(void)context;current_calls++;
 if(mode==7||(mode==8&&current_calls>=2)||(mode==20&&current_calls>=3)||(mode==31&&current_calls>=4))return 0;
 if(mode==9){memset(&original,0,sizeof(original));memset(&channel,0,sizeof(channel));memset(&ports,0,sizeof(ports));}
 if(mode==17){uint64_t expires=9;assert(imortal_control_authority_guarded_step(&state,&expires)==-1&&expires==0);}
 return 1;
}
int main(int argc,char **argv){
 assert(argc==3);mode=(unsigned)atoi(argv[1]);assert(!fcntl(10,F_SETFD,FD_CLOEXEC));assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 struct stat st;assert(!fstat(10,&st));channel=(struct imortal_control_authority_channel){.version=2,.role=1,.timeout_ms=1000,.creator_pid=(unsigned)getppid(),.creator_uid=geteuid(),.creator_gid=getegid(),.device=st.st_dev,.inode=st.st_ino};memset(channel.scope_binding,3,32);
 memcpy(original.public_key_der,exchange_public_key,91);assert(SHA256(exchange_public_key,91,original.authority_sha256));memset(original.channel_key_sha256,2,32);memset(original.channel_binding_sha256,3,32);original.epoch=1;original.actor_pid=(unsigned)getpid();original.actor_uid=geteuid();original.creator_pid=(unsigned)getppid();original.creator_uid=geteuid();
 struct imortal_control_admission a;memset(&a,1,sizeof(a));a.root.role=3;a.root.uid=geteuid();a.root.gid=getegid();a.actor_pid=original.actor_pid;a.creator_pid=original.creator_pid;a.creator_uid=original.creator_uid;a.process_start_ticks=1;a.epoch=1;a.total_ms=1000;a.startup_ms=250;memcpy(a.channel_binding,original.channel_binding_sha256,32);
 ports=(struct imortal_control_authority_ports){clock_port,current_port,NULL};if(mode==16)ports.current=NULL;
 int staged=imortal_control_authority_context_stage(&prepared,&a,&original,&channel,(unsigned)getppid()+(mode==11?100000:0),geteuid(),getegid(),mode==15?3:mode>=30?2:1,&ports);
 assert(staged==(mode!=15&&mode!=16));
 int begun=0;

 if(mode==14){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=0&&dup2(fd,10)==10);if(fd!=10)close(fd);}
 if(staged){
  struct imortal_control_authority_exchange early={0};assert(!imortal_control_authority_guarded_begin(&early,&prepared));
  uint64_t before=9;assert(imortal_control_authority_guarded_step(&state,&before)==-1&&before==0);
  if(mode==27)assert(imortal_control_authority_guarded_lock_v2()==0);
  const int expected_fds[]={10};assert(imortal_runtime_guard_inherited_descriptors(expected_fds,1)==0);
  assert(imortal_runtime_guard_init()==0&&imortal_runtime_guard_owner()==0);
  if(mode==26){
   struct sock_filter code[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_landlock_create_ruleset,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
   struct sock_fprog program={4,code};assert(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)==0);
  }
  int confined=imortal_control_authority_guarded_lock_v2();
  if(mode==26||mode==27){assert(!confined);uint64_t denied=9;assert(imortal_control_authority_guarded_step(&state,&denied)==-1&&denied==0);puts("{\"passed\":true,\"staged\":true,\"confined\":false}");return 0;}
  assert(confined&&imortal_runtime_guard_check()==0&&!imortal_control_authority_guarded_lock_v2());
  assert(imortal_control_authority_guarded_metadata_ready()&&!imortal_control_authority_guarded_lock());
  assert(imortal_runtime_guard_inherited_descriptors(expected_fds,1)==0);
  assert(imortal_runtime_guard_inherited_descriptors(NULL,0)==-1);
  int opened=open("/dev/null",O_RDONLY);int open_error=errno;if(opened>=0)close(opened);assert(opened<0&&open_error==EACCES);
  errno=0;assert(open(argv[2],O_RDONLY)==-1&&errno==EACCES);
  errno=0;assert(open(argv[2],O_WRONLY|O_TRUNC)==-1&&errno==EACCES);
  errno=0;assert(open("/proc/self/environ",O_RDONLY)==-1&&errno==EACCES);
  errno=0;assert(unlink(argv[2])==-1&&(errno==EPERM||errno==EACCES));
  int network=socket(AF_INET,SOCK_STREAM,0);int socket_error=errno;if(network>=0)close(network);assert(network<0&&socket_error==EPERM);
  char *const args[]={"false",NULL};char *const clean_env[]={NULL};assert(execve("/bin/false",args,clean_env)==-1&&errno==EPERM);
  pid_t denied=fork();if(denied==0)_exit(71);assert(denied==-1&&errno==EPERM);

  struct imortal_control_authority_context rebound={0};assert(!imortal_control_authority_context_stage(&rebound,&a,&original,&channel,(unsigned)getppid(),geteuid(),getegid(),1,&ports));
  assert(!imortal_control_authority_guarded_begin(&early,&prepared));
  begun=imortal_control_authority_guarded_begin(&state,&prepared);assert(begun==(mode!=7&&mode!=10&&mode!=14&&mode!=17));
  if(mode==13)state.started.tv_sec-=6;
  uint64_t rejected=9;assert(imortal_control_authority_exchange_step(&state,&rejected)==-1&&rejected==0);
 }
 int result=-1;uint64_t expires=0;unsigned pending=0;
 if(begun)for(unsigned i=0;i<1024;i++){result=imortal_control_authority_guarded_step(&state,&expires);if(result)break;pending++;struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
 int valid=mode==0||mode==9||mode==12||mode==19||mode==23||mode==30||mode==31;assert((result==1)==valid);assert((expires!=0)==valid);
 if(staged)for(int fd=3;fd<96;fd++)if(fd!=10)assert(fcntl(fd,F_GETFD)==-1&&errno==EBADF);
 if(mode==28||mode==29)assert(current_calls==1);
 if(mode==23)assert(sends==2);else assert(sends<=1);
 if(mode==8)assert(current_calls==2);
 if(mode==20)assert(current_calls==3);
 assert(imortal_control_authority_guarded_step(&state,&expires)==-1&&expires==0);
 assert(!imortal_control_authority_guarded_begin(&state,&prepared));
 if(mode==30||mode==31){
  struct imortal_control_authority_exchange next={0};int started=imortal_control_authority_guarded_begin(&next,&prepared);assert(started==(mode==30));
  int next_result=-1;uint64_t next_expiry=0;
  if(started)for(unsigned i=0;i<1024;i++){next_result=imortal_control_authority_guarded_step(&next,&next_expiry);if(next_result)break;struct timespec delay={0,1000000};nanosleep(&delay,NULL);}
  assert((next_result==1)==(mode==30));assert(sends==(mode==30?2u:1u));
  assert(!imortal_control_authority_guarded_begin(&next,&prepared));
 }

 printf("{\"passed\":true,\"staged\":%s,\"confined\":%s,\"pending\":%u,\"current_calls\":%u}\n",staged?"true":"false",staged?"true":"false",pending,current_calls);return 0;
}
