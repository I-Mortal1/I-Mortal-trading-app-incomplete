#define _GNU_SOURCE
#include "control_authority_guarded.h"
#include "control_terminal_output.h"
#include "runtime_guard.h"
#include "filesystem_guard.h"
#include "control_filesystem_v2.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int lock_attempted,locked,metadata_policy;static pid_t locked_pid,locked_thread;
int imortal_control_authority_guarded_lock(void){
 if(lock_attempted)return 0;
 lock_attempted=1;
 if(imortal_runtime_guard_owner()!=0||imortal_runtime_guard_check()!=0||imortal_filesystem_guard(-1)!=0)return 0;
 locked_pid=getpid();locked_thread=(pid_t)syscall(SYS_gettid);locked=1;return 1;
}
int imortal_control_authority_guarded_lock_v2(void){
 if(lock_attempted)return 0;
 lock_attempted=1;
 if(imortal_runtime_guard_owner()!=0||imortal_runtime_guard_check()!=0||imortal_control_filesystem_v2()!=0)return 0;
 locked_pid=getpid();locked_thread=(pid_t)syscall(SYS_gettid);metadata_policy=1;locked=1;return 1;
}
int imortal_control_authority_guarded_ready(void){return locked&&locked_pid==getpid()&&locked_thread==(pid_t)syscall(SYS_gettid)&&imortal_runtime_guard_owner()==0&&imortal_runtime_guard_check()==0;}
int imortal_control_authority_guarded_metadata_ready(void){return metadata_policy&&imortal_control_authority_guarded_ready();}
static int owner(struct imortal_control_authority_exchange *s){return imortal_control_authority_guarded_ready()&&s&&s->used&&s->owner==getpid()&&s->owner==s->thread&&s->thread==(pid_t)syscall(SYS_gettid);}
static int fresh(struct imortal_control_authority_exchange *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->last.tv_sec||(now.tv_sec==s->last.tv_sec&&now.tv_nsec<s->last.tv_nsec))return 0;
 time_t sec=now.tv_sec-s->started.tv_sec;long ns=now.tv_nsec-s->started.tv_nsec;if(ns<0){sec--;ns+=1000000000;}
 if(sec<0||sec>5||(uint64_t)sec*1000+(unsigned long)ns/1000000>=s->reply.channel.timeout_ms)return 0;
 s->last=now;return 1;
}
static int channel(const struct imortal_control_authority_channel *p){
 struct stat st;struct ucred creator;int type=0,pass=0,flags=fcntl(10,F_GETFD),mode=fcntl(10,F_GETFL);socklen_t n=sizeof(type),m=sizeof(pass),k=sizeof(creator);
 return flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_NONBLOCK)&&(mode&O_ACCMODE)==O_RDWR&&!fstat(10,&st)&&S_ISSOCK(st.st_mode)&&
  (uint64_t)st.st_dev==p->device&&(uint64_t)st.st_ino==p->inode&&
  !getsockopt(10,SOL_SOCKET,SO_TYPE,&type,&n)&&n==sizeof(type)&&type==SOCK_SEQPACKET&&
  !getsockopt(10,SOL_SOCKET,SO_PASSCRED,&pass,&m)&&m==sizeof(pass)&&pass==1&&
  !getsockopt(10,SOL_SOCKET,SO_PEERCRED,&creator,&k)&&k==sizeof(creator)&&creator.pid==(pid_t)p->creator_pid&&creator.uid==p->creator_uid&&creator.gid==p->creator_gid;
}
int imortal_control_authority_guarded_step(struct imortal_control_authority_exchange *s,uint64_t *expires){
 if(!imortal_control_terminal_output(s,sizeof(*s),s?&s->used:NULL,s?&s->finished:NULL,expires,sizeof(*expires)))return -1;
 if(!owner(s)||s->busy){s->finished=1;return -1;}
 s->busy=1;s->finished=I_MORTAL_CONTROL_VERIFYING;int result=-1;
 if(!s->nonce.used||!s->approval.used||!s->reply.used||++s->steps>1024||!fresh(s)||!channel(&s->reply.channel)||!owner(s))goto done;
 if(!s->sent){
  ssize_t n=send(10,s->request,132,MSG_DONTWAIT|MSG_NOSIGNAL);
  if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){if(owner(s)&&fresh(s))result=0;goto done;}
  if(n!=132||!owner(s)||!fresh(s))goto done;
  s->sent=1;
 }
 unsigned char response[120];int received=imortal_control_authority_reply_step(&s->reply,response);
 if(s->finished!=I_MORTAL_CONTROL_VERIFYING||!owner(s)||!fresh(s)||received<0)goto done;
 if(!received){result=0;goto done;}
 if(!imortal_control_approval_verify(&s->approval,response,120,expires)||s->finished!=I_MORTAL_CONTROL_VERIFYING||!owner(s)||!fresh(s))goto done;
 result=1;
done:
 if(s->finished!=I_MORTAL_CONTROL_VERIFYING)result=-1;
 s->finished=result==0?0:I_MORTAL_CONTROL_RETIRED;
 if(result!=1)*expires=0;
 s->busy=0;return result;
}
