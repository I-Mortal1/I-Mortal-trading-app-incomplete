#define _GNU_SOURCE
#include "receiver_guardian_adapter.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
/* Reject aliasing before clearing output or consuming the one-attempt state.
 * These are trusted native pointers, not a validation API for arbitrary memory. */
static int disjoint(const void *a,size_t an,const void *b,size_t bn){
 uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
 if(!a||!b||!an||!bn||x>UINTPTR_MAX-(an-1)||y>UINTPTR_MAX-(bn-1))return 0;
 return x+an-1<y||y+bn-1<x;
}
static int owner(struct imortal_receiver_guardian_adapter *s){return s&&s->used&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&getuid()==geteuid()&&getgid()==getegid()&&geteuid()!=0;}
static int descriptors(struct imortal_receiver_guardian_adapter *s){
 for(unsigned i=0;i<=s->authority.fd_count;i++){
  int fd=i==s->authority.fd_count?s->directory_fd:s->authority.supervisor_only_fds[i];
  struct stat st;int flags=fcntl(fd,F_GETFD);
  if(fd<3||flags<0||!(flags&FD_CLOEXEC)||fstat(fd,&st)||
   (uint64_t)st.st_dev!=s->identity[i].device||(uint64_t)st.st_ino!=s->identity[i].inode||
   (unsigned)st.st_mode!=s->identity[i].mode||st.st_uid!=s->identity[i].uid||st.st_gid!=s->identity[i].gid)return 0;
 }
 return 1;
}
static int authorized(struct imortal_receiver_guardian_adapter *s){
 return descriptors(s)&&s->authority.current(s->authority.binding,s->authority.context)==1&&descriptors(s);
}
static int snapshot(struct imortal_receiver_guardian_adapter *s,struct imortal_receiver_cgroup_events *events){
 return descriptors(s)&&imortal_receiver_cgroup_bound_read(s->directory_fd,&s->pin,events)==1&&descriptors(s);
}
static int enter(struct imortal_receiver_guardian_adapter *s,const uint8_t binding[32]){
 if(!owner(s)||s->busy||!binding||memcmp(binding,s->authority.binding,32))return 0;
 s->busy=1;return 1;
}
static int current(const uint8_t binding[32],void *context){
 struct imortal_receiver_guardian_adapter *s=context;struct imortal_receiver_cgroup_events events;
 if(!enter(s,binding))return 0;
 int ok=authorized(s)&&snapshot(s,&events)&&authorized(s);s->busy=0;return ok;
}
static int empty(const uint8_t binding[32],void *context){
 struct imortal_receiver_guardian_adapter *s=context;struct imortal_receiver_cgroup_events events;
 if(!enter(s,binding))return 0;
 int ok=authorized(s)&&snapshot(s,&events)&&!events.populated&&authorized(s);
 if(ok)s->owned=1;
 s->busy=0;return ok;
}
static int contains(const uint8_t binding[32],const struct imortal_provider_child children[3],void *context){
 struct imortal_receiver_guardian_adapter *s=context;
 if(!enter(s,binding))return 0;
 int ok=0;
 if(!s->owned||s->membership_attempted||!children)goto end;
 s->membership_attempted=1;
 struct imortal_provider_child copy[3];memcpy(copy,children,sizeof(copy));
 for(unsigned i=0;i<3;i++){
  if(copy[i].pid<=0||copy[i].pidfd<3||copy[i].bootstrap<3)goto end;
  for(unsigned j=0;j<i;j++)if(copy[i].pid==copy[j].pid||copy[i].pidfd==copy[j].pidfd)goto end;
 }
 if(authorized(s)&&s->authority.contains(s->authority.binding,copy,s->authority.context)==1&&authorized(s))ok=1;
end:s->busy=0;return ok;
}
static int stop(const uint8_t binding[32],void *context){
 struct imortal_receiver_guardian_adapter *s=context;struct imortal_receiver_cgroup_events events;
 if(!enter(s,binding))return 0;
 int ok=0;
 if(!s->owned||s->stop_attempted)goto end;
 s->stop_attempted=1;
 /* Cleanup of an already-owned exact group is independent of permission to
  * initiate new work. Burn attempt before ports, including uncertain failure. */
 if(snapshot(s,&events)&&s->authority.stop(s->authority.binding,s->authority.context)==1&&descriptors(s))ok=1;
end:s->busy=0;return ok;
}
int imortal_receiver_guardian_adapter_init(struct imortal_receiver_guardian_adapter *s,
 const struct imortal_receiver_group_guardian *authority,int directory_fd,
 const struct imortal_receiver_cgroup_pin *pin,struct imortal_receiver_group_guardian *out){
 if(!out||!s||!authority||!pin||
  !disjoint(s,sizeof(*s),out,sizeof(*out))||
  !disjoint(s,sizeof(*s),authority,sizeof(*authority))||
  !disjoint(s,sizeof(*s),pin,sizeof(*pin))||
  !disjoint(out,sizeof(*out),authority,sizeof(*authority))||
  !disjoint(out,sizeof(*out),pin,sizeof(*pin))||s->used)return 0;
 memset(out,0,sizeof(*out));
 s->used=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!owner(s)||!authority||!pin)return 0;
 s->authority=*authority;s->pin=*pin;s->directory_fd=directory_fd;
 if(!s->authority.current||!s->authority.contains||!s->authority.stop||s->authority.empty||
  !s->authority.fd_count||s->authority.fd_count>3)return 0;
 unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=s->authority.binding[i];if(!nonzero)return 0;
 for(unsigned i=0;i<=s->authority.fd_count;i++){
  int fd=i==s->authority.fd_count?directory_fd:s->authority.supervisor_only_fds[i];struct stat st;
  if(fd<3||fcntl(fd,F_GETFD)<0||!(fcntl(fd,F_GETFD)&FD_CLOEXEC)||fstat(fd,&st))return 0;
  for(unsigned j=0;j<i;j++)if(fd==s->authority.supervisor_only_fds[j])return 0;
  s->identity[i]=(struct imortal_receiver_guardian_fd){(uint64_t)st.st_dev,(uint64_t)st.st_ino,(unsigned)st.st_mode,st.st_uid,st.st_gid};
 }
 if(!current(s->authority.binding,s))return 0;
 memcpy(out->binding,s->authority.binding,32);out->fd_count=s->authority.fd_count+1;
 for(unsigned i=0;i<s->authority.fd_count;i++)out->supervisor_only_fds[i]=s->authority.supervisor_only_fds[i];
 out->supervisor_only_fds[s->authority.fd_count]=directory_fd;
 out->current=current;out->empty=empty;out->contains=contains;out->stop=stop;out->context=s;return 1;
}
