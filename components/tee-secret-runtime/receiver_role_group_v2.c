#define _GNU_SOURCE
#include "receiver_role_group_v2.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <unistd.h>
struct handoff {int (*entries[3])(void *);int (*prepare)(unsigned,const struct imortal_provider_child [3],void *);void *context;struct imortal_control_authority_channel authority;unsigned guardian_count;int guardian_fds[4];struct stat guardian_identity[4];};
static int guardian_inventory(const struct handoff *h,int present){
 DIR *d=opendir("/proc/self/fd");if(!d)return 0;struct statfs fs;unsigned seen=0,count=0;int valid=0;
 if(fstatfs(dirfd(d),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 for(;;){errno=0;struct dirent *e=readdir(d);if(!e){valid=!errno&&count==(present?h->guardian_count:0);break;}if(++seen>4096)break;if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  const char *name=e->d_name;for(unsigned i=0;name[i];i++)if(name[i]<'0'||name[i]>'9')goto done;
  char *end=NULL;errno=0;unsigned long n=strtoul(name,&end,10);if(errno||!end||*end||n>INT_MAX)break;int fd=(int)n;if(fd==dirfd(d))continue;struct stat st;if(fstat(fd,&st))break;
  int protected=0,listed=0;for(unsigned i=0;i<h->guardian_count;i++)if(st.st_dev==h->guardian_identity[i].st_dev&&st.st_ino==h->guardian_identity[i].st_ino){protected=1;if(fd==h->guardian_fds[i]&&st.st_mode==h->guardian_identity[i].st_mode)listed=1;}
  if(protected){if(!present||!listed)break;count++;}
 }
done:if(closedir(d))valid=0;return valid;
}
static int single_thread(void){
 DIR *d=opendir("/proc/self/task");if(!d)return 0;struct statfs fs;unsigned count=0,seen=0;int valid=0;
 if(fstatfs(dirfd(d),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 for(;;){errno=0;struct dirent *e=readdir(d);if(!e){valid=!errno&&count==1;break;}if(++seen>4096)break;if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  char *end=NULL;errno=0;unsigned long tid=strtoul(e->d_name,&end,10);if(errno||!end||*end||tid!=(unsigned long)getpid()||++count!=1)break;
 }
done:if(closedir(d))valid=0;return valid;
}
static int basic(void){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};return getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&syscall(SYS_gettid)==getpid()&&single_thread()&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
static int aliases(const struct imortal_control_authority_channel *p,int present){
 DIR *d=opendir("/proc/self/fd");if(!d)return 0;struct statfs fs;unsigned entries=0,count=0;int valid=0;
 if(fstatfs(dirfd(d),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 for(;;){errno=0;struct dirent *entry=readdir(d);if(!entry){valid=!errno&&count==(unsigned)present;break;}if(++entries>4096)break;if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
  const char *name=entry->d_name;for(unsigned i=0;name[i];i++)if(name[i]<'0'||name[i]>'9')goto done;
  char *end=NULL;errno=0;unsigned long n=strtoul(name,&end,10);if(errno||!end||*end||n>INT_MAX)break;int fd=(int)n;if(fd==dirfd(d))continue;struct stat st;if(fstat(fd,&st))break;
  if((uint64_t)st.st_dev==p->device&&(uint64_t)st.st_ino==p->inode){if(!S_ISSOCK(st.st_mode)||fd!=10||!present)break;count++;}
 }
done:if(closedir(d))valid=0;return valid;
}
static int channel(const struct imortal_control_authority_channel *p,int inherited){
 unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=p->scope_binding[i];
 if(!basic()||p->version!=2||p->role!=1||p->timeout_ms<250||p->timeout_ms>5000||!p->creator_pid||p->creator_pid>INT_MAX||!p->creator_uid||!p->creator_gid||!p->device||!p->inode||!nonzero)return 0;
 struct pollfd activity={.fd=10,.events=POLLIN|POLLRDHUP};if(poll(&activity,1,0)<0||activity.revents&(POLLERR|POLLHUP|POLLNVAL|POLLRDHUP))return 0;
 struct stat st;struct ucred creator;struct sockaddr_un address={0};int flags=fcntl(10,F_GETFD),mode=fcntl(10,F_GETFL),kind=0,pass=0;socklen_t n=sizeof(kind),m=sizeof(pass),k=sizeof(creator),a=sizeof(address);
 if(flags<0||!!(flags&FD_CLOEXEC)==inherited||mode<0||(mode&O_ACCMODE)!=O_RDWR||!(mode&O_NONBLOCK)||fstat(10,&st)||!S_ISSOCK(st.st_mode)||(uint64_t)st.st_dev!=p->device||(uint64_t)st.st_ino!=p->inode||st.st_uid!=p->creator_uid||st.st_gid!=p->creator_gid||getsockopt(10,SOL_SOCKET,SO_TYPE,&kind,&n)||n!=sizeof(kind)||kind!=SOCK_SEQPACKET||getsockopt(10,SOL_SOCKET,SO_PASSCRED,&pass,&m)||m!=sizeof(pass)||pass!=1||getpeername(10,(struct sockaddr *)&address,&a)||address.sun_family!=AF_UNIX||getsockopt(10,SOL_SOCKET,SO_PEERCRED,&creator,&k)||k!=sizeof(creator)||creator.pid!=(pid_t)p->creator_pid||creator.uid!=p->creator_uid||creator.gid!=p->creator_gid)return 0;
 const int options[]={SO_RCVTIMEO,SO_SNDTIMEO};for(unsigned i=0;i<2;i++){struct timeval t={0};socklen_t size=sizeof(t);if(getsockopt(10,SOL_SOCKET,options[i],&t,&size)||size!=sizeof(t)||t.tv_sec<0||t.tv_sec>5||t.tv_usec<0||t.tv_usec>=1000000||(uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_usec!=(uint64_t)p->timeout_ms*1000)return 0;}
 return aliases(p,1)&&basic();
}
static int enter(struct handoff *h,unsigned role){
 if(!guardian_inventory(h,0)||!channel(&h->authority,0))return 0;
 if(role<2){if(close(10)||!aliases(&h->authority,0)||fcntl(10,F_GETFD)!=-1||errno!=EBADF)return 0;}
 else if(role==2){if(fcntl(10,F_SETFD,0)||!channel(&h->authority,1))return 0;}
 else return 0;
 return h->entries[role](h->context);
}
static int node(void *p){return enter(p,0);}
static int principal(void *p){return enter(p,1);}
static int control(void *p){return enter(p,2);}
static int prepare(unsigned phase,const struct imortal_provider_child children[3],void *opaque){struct handoff *h=opaque;return guardian_inventory(h,1)&&channel(&h->authority,0)&&h->prepare(phase,children,h->context)==1&&guardian_inventory(h,1)&&channel(&h->authority,0);}
int imortal_receiver_role_group_v2_run(struct imortal_receiver_role_group_v2 *s,unsigned timeout,int (*const entries[3])(void *),int (*callback)(unsigned,const struct imortal_provider_child [3],void *),void *context,const struct imortal_receiver_group_guardian *guardian,const struct imortal_control_authority_channel *authority){
 if(!s||s->used||s->core.used)return 0;
 s->used=1;
 if(!entries||!entries[0]||!entries[1]||!entries[2]||!callback||!guardian||!authority||guardian->fd_count<1||guardian->fd_count>4)return 0;
 struct handoff h={.entries={entries[0],entries[1],entries[2]},.prepare=callback,.context=context,.authority=*authority};const struct imortal_receiver_group_guardian g=*guardian;
 if(!channel(&h.authority,0))return 0;
 h.guardian_count=g.fd_count;
 for(unsigned i=0;i<g.fd_count;i++){struct stat st;if(g.supervisor_only_fds[i]==10||fstat(g.supervisor_only_fds[i],&st)||(st.st_dev==h.authority.device&&st.st_ino==h.authority.inode))return 0;h.guardian_fds[i]=g.supervisor_only_fds[i];h.guardian_identity[i]=st;}
 if(!guardian_inventory(&h,1))return 0;
 int (*const fixed[3])(void *)={node,principal,control};return imortal_receiver_role_group_run(&s->core,timeout,fixed,prepare,&h,&g);
}
int imortal_receiver_role_group_v2_observe(struct imortal_receiver_role_group_v2 *s){return s&&s->used?imortal_receiver_role_group_observe(&s->core):0;}

