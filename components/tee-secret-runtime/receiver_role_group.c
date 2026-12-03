#define _GNU_SOURCE
#include "receiver_role_group.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
struct launch {
 struct imortal_receiver_role_group *state;
 int (*entries[3])(void *);
 int (*prepare)(unsigned,const struct imortal_provider_child [3],void *);
 void *context;
};
static int owner(struct imortal_receiver_role_group *s){return s&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&geteuid()!=0&&getuid()==geteuid()&&getgid()==getegid();}
static int descriptors(struct imortal_receiver_role_group *s){
 for(unsigned i=0;i<s->guardian.fd_count;i++){
  struct stat st;int fd=s->guardian.supervisor_only_fds[i],flags=fcntl(fd,F_GETFD);
  if(flags<0||!(flags&FD_CLOEXEC)||fstat(fd,&st)||(uint64_t)st.st_dev!=s->fd_identity[i].device||
   (uint64_t)st.st_ino!=s->fd_identity[i].inode||(unsigned)st.st_mode!=s->fd_identity[i].mode||st.st_uid!=s->fd_identity[i].uid||st.st_gid!=s->fd_identity[i].gid)return 0;
 }
 return 1;
}
static int current(struct imortal_receiver_role_group *s){return owner(s)&&descriptors(s)&&s->guardian.current(s->guardian.binding,s->guardian.context)==1&&descriptors(s);}
static int child(struct launch *p,unsigned role){
 for(unsigned i=0;i<p->state->guardian.fd_count;i++)if(close(p->state->guardian.supervisor_only_fds[i]))return 0;
 (void)p->entries[role](p->context);
 /* Provider-group's nonzero-exit path retires all peers immediately. A clean
  * application return must not leave its privileged companions running. */
 return 0;
}
static int node(void *p){return child(p,0);}
static int principal(void *p){return child(p,1);}
static int control(void *p){return child(p,2);}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *opaque){
 struct launch *p=opaque;struct imortal_receiver_role_group *s=p->state;
 if(!current(s)||p->prepare(phase,children,p->context)!=1||!current(s))return 0;
 if(phase==IMORTAL_PROVIDER_ALL_CHILDREN_KNOWN){
  if(s->guardian.contains(s->guardian.binding,children,s->guardian.context)!=1||!current(s))return 0;
 }else if(phase!=IMORTAL_PROVIDER_PEERS_KNOWN)return 0;
 return 1;
}
static int observe(struct imortal_receiver_role_group *s){
 if(!owner(s)||!s->owns_group)return 0;
 s->retired=0;if(s->observations++>=8192)return 0;
 unsigned pending=0;
 for(unsigned i=0;i<3;i++){
  struct imortal_provider_child *c=&s->children.children[i];struct imortal_provider_retirement *r=&s->children.retirement[i];
  if(c->pid<=0||r->reaped)continue;
  siginfo_t status={0};
  if(c->pidfd<3||waitid(P_PIDFD,(id_t)c->pidfd,&status,WEXITED|WNOHANG|WNOWAIT)||!status.si_pid){pending=1;continue;}
  if(status.si_pid!=c->pid||waitid(P_PIDFD,(id_t)c->pidfd,&status,WEXITED|WNOHANG)||status.si_pid!=c->pid){pending=1;continue;}
  r->reaped=1;close(c->pidfd);close(c->bootstrap);c->pidfd=-1;c->bootstrap=-1;
 }
 if(pending||!s->stop_acknowledged||!current(s)||s->guardian.empty(s->guardian.binding,s->guardian.context)!=1||!current(s))return 0;
 s->retired=1;return 1;
}
int imortal_receiver_role_group_observe(struct imortal_receiver_role_group *s){
 if(!owner(s)||!s->used||s->busy||!s->owns_group)return 0;
 s->busy=1;int result=observe(s);s->busy=0;return result;
}
int imortal_receiver_role_group_run(struct imortal_receiver_role_group *s,unsigned timeout,
 int (*const entries[3])(void *),int (*callback)(unsigned,const struct imortal_provider_child [3],void *),
 void *context,const struct imortal_receiver_group_guardian *guardian){
 if(!s||s->used||s->children.used)return 0;
 s->used=1;s->busy=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!owner(s)||timeout<250||timeout>15000||!entries||!entries[0]||!entries[1]||!entries[2]||!callback||!guardian)goto denied;
 s->guardian=*guardian;unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=s->guardian.binding[i];
 if(!nonzero||!s->guardian.current||!s->guardian.contains||!s->guardian.stop||!s->guardian.empty||!s->guardian.fd_count||s->guardian.fd_count>4)goto denied;
 for(unsigned i=0;i<s->guardian.fd_count;i++){
  struct stat st;int fd=s->guardian.supervisor_only_fds[i],flags=fcntl(fd,F_GETFD);
  if(fd<3||flags<0||!(flags&FD_CLOEXEC)||fstat(fd,&st))goto denied;
  for(unsigned j=0;j<i;j++)if(s->guardian.supervisor_only_fds[j]==fd)goto denied;
  s->fd_identity[i]=(struct imortal_receiver_guardian_fd){(uint64_t)st.st_dev,(uint64_t)st.st_ino,(unsigned)st.st_mode,st.st_uid,st.st_gid};
 }
 struct launch launch={.state=s,.entries={entries[0],entries[1],entries[2]},.prepare=callback,.context=context};
 if(!current(s)||s->guardian.empty(s->guardian.binding,s->guardian.context)!=1||!current(s))goto denied;
 s->owns_group=1;
 int (*const selected[3])(void *)={node,principal,control};
 (void)imortal_provider_group_supervise(&s->children,timeout,selected,prepare,&launch);
 s->stop_requested=1;
 /* Cleanup of an already-owned group must still be attempted after current
  * authorization is revoked. Never send through replaced/closed descriptors. */
 if(descriptors(s)&&s->guardian.stop(s->guardian.binding,s->guardian.context)==1&&descriptors(s))s->stop_acknowledged=1;
 {int retired=observe(s);s->busy=0;return retired;}
denied:
 s->busy=0;return 0;
}
