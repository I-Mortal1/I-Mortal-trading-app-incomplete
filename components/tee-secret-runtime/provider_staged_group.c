#define _GNU_SOURCE
#include "provider_staged_group.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <linux/magic.h>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/vfs.h>
#include <stdlib.h>
#include <limits.h>
static int single_thread(void){
    DIR *directory=opendir("/proc/self/task");if(!directory)return 0;
    struct statfs fs;unsigned entries=0,threads=0;int valid=0;
    if(fstatfs(dirfd(directory),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
    for(;;){errno=0;struct dirent *entry=readdir(directory);if(!entry){valid=!errno&&threads==1;break;}if(++entries>64)break;
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        threads++;if(threads>1)break;
    }
done:if(closedir(directory))valid=0;return valid;
}
static int basic(void){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};return getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&syscall(SYS_gettid)==getpid()&&single_thread()&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
struct launch {struct imortal_provider_staged_group *s;int (*stage)(unsigned,void *);void *context;};
static int owner(struct imortal_provider_staged_group *s){return s&&s->used&&s->owner==getpid()&&basic()&&syscall(SYS_gettid)==getpid()&&getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid();}
static int guardian_fds(struct imortal_provider_staged_group *s){
 for(unsigned i=0;i<s->guardian.fd_count;i++){int fd=s->guardian.supervisor_only_fds[i];struct stat st;if(fd<3||fcntl(fd,F_GETFD)!=FD_CLOEXEC||fstat(fd,&st)||(uint64_t)st.st_dev!=s->identity[i].device||(uint64_t)st.st_ino!=s->identity[i].inode||(unsigned)st.st_mode!=s->identity[i].mode||st.st_uid!=s->identity[i].uid||st.st_gid!=s->identity[i].gid)return 0;}
 return 1;
}
static int guardian_inventory(const struct imortal_provider_staged_group *s,int present){
 DIR *d=opendir("/proc/self/fd");if(!d)return 0;struct statfs fs;unsigned seen=0,count=0;int valid=0;
 if(fstatfs(dirfd(d),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 for(;;){errno=0;struct dirent *e=readdir(d);if(!e){valid=!errno&&count==(present?s->guardian.fd_count:0);break;}if(++seen>4096)break;if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  const char *name=e->d_name;for(unsigned i=0;name[i];i++)if(name[i]<'0'||name[i]>'9')goto done;
  char *end=NULL;errno=0;unsigned long n=strtoul(name,&end,10);if(errno||!end||*end||n>INT_MAX)break;int fd=(int)n;if(fd==dirfd(d))continue;struct stat st;if(fstat(fd,&st))break;
  int protected=0,listed=0;for(unsigned i=0;i<s->guardian.fd_count;i++)if(st.st_dev==s->identity[i].device&&st.st_ino==s->identity[i].inode){protected=1;if(fd==s->guardian.supervisor_only_fds[i]&&st.st_mode==s->identity[i].mode)listed=1;}
  if(protected){if(!present||!listed)break;count++;}
 }
done:if(closedir(d))valid=0;return valid;
}
static int current(struct imortal_provider_staged_group *s){return owner(s)&&guardian_fds(s)&&guardian_inventory(s,1)&&s->guardian.current(s->guardian.binding,s->guardian.context)==1&&guardian_fds(s);}
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return 0;return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;}
static int before(uint64_t end){uint64_t n=now();return n&&n<end;}
static int stage(unsigned role,void *opaque){
 struct launch *p=opaque;struct imortal_provider_staged_group *s=p->s;
 for(unsigned i=0;i<s->guardian.fd_count;i++)if(close(s->guardian.supervisor_only_fds[i]))return 0;
 for(unsigned i=0;i+1<role;i++){if(close(s->children[i].child.pidfd)||close(s->children[i].child.bootstrap)||close(s->children[i].readiness))return 0;}
 return guardian_inventory(s,0)?p->stage(role,p->context):0;
}
static int handle(struct imortal_provider_staged_child *c,unsigned index){int fds[]={c->child.pidfd,c->child.bootstrap,c->readiness};struct stat st;return index<3&&fds[index]>=3&&fcntl(fds[index],F_GETFD)==FD_CLOEXEC&&!fstat(fds[index],&st)&&(uint64_t)st.st_dev==c->device[index]&&(uint64_t)st.st_ino==c->inode[index];}
static int child_fds(struct imortal_provider_staged_group *s,unsigned index){
 struct imortal_provider_staged_child *c=s->children+index;int fds[]={c->child.pidfd,c->child.bootstrap,c->readiness};
 for(unsigned i=0;i<3;i++){struct stat st;if(fds[i]<3||fcntl(fds[i],F_GETFD)!=FD_CLOEXEC||fstat(fds[i],&st)||(uint64_t)st.st_dev!=c->device[i]||(uint64_t)st.st_ino!=c->inode[i])return 0;}
 int mode=fcntl(c->child.bootstrap,F_GETFL);return mode>=0&&(mode&O_ACCMODE)==O_WRONLY&&(mode&O_NONBLOCK);
}
static int same_children(struct imortal_provider_staged_group *s,const struct imortal_provider_child c[3]){for(unsigned i=0;i<3;i++)if(c[i].pid!=s->children[i].child.pid||c[i].pidfd!=s->children[i].child.pidfd||c[i].bootstrap!=s->children[i].child.bootstrap)return 0;return 1;}
static int alive(struct imortal_provider_staged_group *s){
 for(unsigned i=0;i<3;i++){siginfo_t status={0};if(s->children[i].child.pid<=0||!child_fds(s,i)||waitid(P_PIDFD,(id_t)s->children[i].child.pidfd,&status,WEXITED|WNOHANG|WNOWAIT)||status.si_pid)return 0;}
 return 1;
}
static int observe(struct imortal_provider_staged_group *s){
 if(!owner(s)||!s->owned||s->observations++>=8192)return 0;
 unsigned pending=0;
 for(unsigned i=0;i<3;i++){struct imortal_provider_staged_child *c=s->children+i;if(c->child.pid<=0||s->reaped[i])continue;siginfo_t status={0};if(!handle(c,0)||waitid(P_PIDFD,(id_t)c->child.pidfd,&status,WEXITED|WNOHANG|WNOWAIT)||status.si_pid!=c->child.pid){pending=1;continue;}if(waitid(P_PIDFD,(id_t)c->child.pidfd,&status,WEXITED|WNOHANG)||status.si_pid!=c->child.pid){pending=1;continue;}s->reaped[i]=1;close(c->child.pidfd);if(handle(c,1))close(c->child.bootstrap);else s->handles_changed=1;if(handle(c,2))close(c->readiness);else s->handles_changed=1;c->child.pidfd=c->child.bootstrap=c->readiness=-1;}
 if(pending||s->handles_changed||!s->stop_acknowledged||!current(s)||s->guardian.empty(s->guardian.binding,s->guardian.context)!=1||!current(s))return 0;
 s->retired=1;return 1;
}
int imortal_provider_staged_group_observe(struct imortal_provider_staged_group *s){if(!owner(s)||s->busy)return 0;s->busy=1;int r=observe(s);s->busy=0;return r;}
int imortal_provider_staged_group_run(struct imortal_provider_staged_group *s,unsigned timeout,const uint8_t scopes[3][32],int (*staging)(unsigned,void *),int (*const input[3])(void *),int (*approve)(const struct imortal_provider_child [3],void *),void *context,const struct imortal_receiver_group_guardian *g){
 if(!s||s->used)return 0;
 s->used=1;s->busy=1;s->owner=getpid();int result=0;
 for(unsigned i=0;i<3;i++){s->children[i].child=(struct imortal_provider_child){-1,-1,-1};s->children[i].readiness=-1;}
 if(!owner(s)||timeout<250||timeout>15000||!scopes||!staging||!input||!input[0]||!input[1]||!input[2]||!approve||!g)goto done;
 sigset_t mask;struct sigaction pipe;if(sigprocmask(SIG_BLOCK,NULL,&mask)||sigaction(SIGPIPE,NULL,&pipe)||(sigismember(&mask,SIGPIPE)!=1&&pipe.sa_handler!=SIG_IGN))goto done;
 const uint64_t start=now(),end=start+timeout;if(!start)goto done;
 uint8_t binding[3][32];memcpy(binding,scopes,sizeof(binding));for(unsigned i=0;i<3;i++){unsigned nonzero=0;for(unsigned b=0;b<32;b++)nonzero|=binding[i][b];if(!nonzero)goto done;for(unsigned j=0;j<i;j++)if(!memcmp(binding[i],binding[j],32))goto done;}
 int (*const entries[3])(void *)={input[0],input[1],input[2]};s->guardian=*g;unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=g->binding[i];
 if(!nonzero||!g->current||!g->contains||!g->stop||!g->empty||g->fd_count<1||g->fd_count>4)goto done;
 for(unsigned i=0;i<g->fd_count;i++){int fd=g->supervisor_only_fds[i];struct stat st;if(fd<3||fcntl(fd,F_GETFD)!=FD_CLOEXEC||fstat(fd,&st))goto done;for(unsigned j=0;j<i;j++)if(g->supervisor_only_fds[j]==fd)goto done;s->identity[i]=(struct imortal_receiver_guardian_fd){st.st_dev,st.st_ino,(unsigned)st.st_mode,st.st_uid,st.st_gid};}
 if(!current(s)||!before(end)||s->guardian.empty(s->guardian.binding,s->guardian.context)!=1||!current(s)||!before(end))goto done;
 s->owned=1;struct launch launch={s,staging,context};
 for(unsigned i=0;i<3;i++){if(!current(s)||!before(end))goto cleanup;int spawned=imortal_provider_staged_spawn(s->children+i,i+1,binding[i],stage,&launch);if(!spawned)_exit(entries[i](context)==1?0:125);if(spawned!=1)goto cleanup;}
 for(;;){if(!current(s)||!before(end)||!alive(s))goto cleanup;unsigned total=0;for(unsigned i=0;i<3;i++){if(!s->ready[i])s->ready[i]=(unsigned)imortal_provider_staged_ready(s->children+i);if(!s->ready[i]&&s->children[i].notice_consumed)goto cleanup;total+=s->ready[i];}if(total==3)break;struct pollfd events[6];for(unsigned i=0;i<3;i++){events[i]=(struct pollfd){s->ready[i]?-1:s->children[i].readiness,POLLIN,0};events[i+3]=(struct pollfd){s->children[i].child.pidfd,POLLIN,0};}uint64_t n=now();if(!n||n>=end||poll(events,6,(int)(end-n))<=0)goto cleanup;}
 {struct imortal_provider_child children[3];for(unsigned i=0;i<3;i++)children[i]=s->children[i].child;if(!current(s)||!alive(s)||!before(end)||s->guardian.contains(s->guardian.binding,children,s->guardian.context)!=1||!same_children(s,children)||!current(s)||!before(end)||approve(children,context)!=1||!same_children(s,children)||!current(s)||!alive(s)||!before(end))goto cleanup;}
 for(unsigned i=0;i<3;i++){unsigned char release=1;if(!current(s)||!alive(s)||!before(end)||write(s->children[i].child.bootstrap,&release,1)!=1)goto cleanup;}
 {struct pollfd events[3];for(unsigned i=0;i<3;i++)events[i]=(struct pollfd){s->children[i].child.pidfd,POLLIN,0};uint64_t n=now();if(n&&n<end)(void)poll(events,3,(int)(end-n));}
cleanup:
 for(unsigned i=0;i<3;i++){struct imortal_provider_staged_child *c=s->children+i;if(c->child.pid>0&&handle(c,0))(void)syscall(SYS_pidfd_send_signal,c->child.pidfd,SIGKILL,NULL,0);}
 if(!s->stop_attempted){s->stop_attempted=1;if(guardian_fds(s)&&s->guardian.stop(s->guardian.binding,s->guardian.context)==1&&guardian_fds(s))s->stop_acknowledged=1;}
 result=observe(s);
done:s->busy=0;return result;
}
