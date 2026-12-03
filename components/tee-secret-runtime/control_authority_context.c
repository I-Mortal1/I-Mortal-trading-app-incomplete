#define _GNU_SOURCE
#include "control_authority_context.h"
#include "control_terminal_output.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <limits.h>
#include <openssl/sha.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int stage_buffers_disjoint(const struct imortal_control_authority_context *s,
 const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,
 const struct imortal_control_authority_channel *c,const struct imortal_control_authority_ports *ports){
 const void *buffers[5]={s,a,p,c,ports};
 const size_t sizes[5]={sizeof(*s),sizeof(*a),sizeof(*p),sizeof(*c),sizeof(*ports)};
 for(unsigned i=0;i<5;i++)for(unsigned j=i+1;j<5;j++)
  if(buffers[i]&&buffers[j]&&!imortal_control_buffers_disjoint(buffers[i],sizes[i],buffers[j],sizes[j]))return 0;
 return 1;
}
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
int imortal_control_authority_context_stage(struct imortal_control_authority_context *s,const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,const struct imortal_control_authority_channel *c,unsigned writer,unsigned uid,unsigned gid,unsigned op,const struct imortal_control_authority_ports *ports){
 if(!s)return 0;
 if(!stage_buffers_disjoint(s,a,p,c,ports))return 0;
 if(s->used){s->ready=0;return 0;}
 s->used=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!a||!p||!c||!ports||!ports->clock||!ports->current||(op!=1&&op!=2)||!writer||writer>INT_MAX||writer==(unsigned)getpid()||!uid||!gid||
  s->owner!=s->thread||!geteuid()||getuid()!=geteuid()||getgid()!=getegid()||imortal_runtime_guard_owner()==0)return 0;
 s->claim=*a;s->profile=*p;s->channel=*c;s->ports=*ports;s->operation=op;s->writer_pid=writer;s->writer_uid=uid;s->writer_gid=gid;
 unsigned char canonical[448];
 if(a->actor_pid!=(uint32_t)getpid()||a->root.uid!=geteuid()||a->root.gid!=getegid()||p->creator_pid!=c->creator_pid||p->creator_uid!=c->creator_uid||memcmp(p->channel_binding_sha256,c->scope_binding,32)||
  !imortal_control_admission_encode(&s->claim,&s->profile,canonical)||!imortal_control_authority_channel_check(&s->channel))return 0;
 s->ready=1;return 1;
}
int imortal_control_authority_guarded_begin(struct imortal_control_authority_exchange *s,const struct imortal_control_authority_context *input){
 if(!s)return 0;
 if(input&&!imortal_control_buffers_disjoint(s,sizeof(*s),input,sizeof(*input)))return 0;
 if(s->used){s->finished=1;return 0;}
 s->used=1;s->busy=1;s->finished=I_MORTAL_CONTROL_STAGING;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(clock_gettime(CLOCK_MONOTONIC,&s->started))goto denied;
 s->last=s->started;
 if(!input||!input->used||!input->ready||input->owner!=s->owner||input->thread!=s->thread||!imortal_control_authority_guarded_ready())goto denied;
 const struct imortal_control_authority_context c=*input;s->reply.channel=c.channel;
 if(!c.ports.clock||!c.ports.current||(c.operation!=1&&c.operation!=2)||!channel(&c.channel)||!fresh(s)||
  !imortal_control_nonce_request(&s->nonce,&c.claim,&c.profile,c.operation,s->request)||s->finished!=I_MORTAL_CONTROL_STAGING||!fresh(s)||
  !imortal_control_approval_begin(&s->approval,&c.profile,s->request,132,c.ports.clock,c.ports.current,c.ports.context)||s->finished!=I_MORTAL_CONTROL_STAGING||!fresh(s)||!imortal_control_authority_guarded_ready()||!channel(&c.channel))goto denied;
 s->reply=(struct imortal_control_authority_reply){.used=1,.owner=s->owner,.thread=s->thread,.writer_pid=c.writer_pid,.writer_uid=c.writer_uid,.writer_gid=c.writer_gid,.channel=c.channel,.started=s->started,.last=s->last};
 if(!SHA256(s->request,132,s->reply.request_hash)||!fresh(s))goto denied;
 s->busy=0;s->finished=0;return 1;
denied:s->finished=I_MORTAL_CONTROL_RETIRED;s->busy=0;return 0;
}
