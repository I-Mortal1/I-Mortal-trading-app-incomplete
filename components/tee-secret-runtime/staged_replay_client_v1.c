#define _GNU_SOURCE
#include "staged_replay_client_v1.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <openssl/sha.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
static int nonzero(const uint8_t *p){unsigned v=0;for(unsigned i=0;i<32;i++)v|=p[i];return v!=0;}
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
static int aliases(const struct imortal_staged_replay_client_pin_v1 *p){
 DIR *d=opendir("/proc/self/fd");if(!d)return 0;struct statfs fs;unsigned entries=0,count=0;int valid=0;
 if(fstatfs(dirfd(d),&fs)||fs.f_type!=PROC_SUPER_MAGIC)goto done;
 for(;;){errno=0;struct dirent *entry=readdir(d);if(!entry){valid=!errno&&count==1;break;}if(++entries>4096)break;if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
  const char *name=entry->d_name;for(unsigned i=0;name[i];i++)if(name[i]<'0'||name[i]>'9')goto done;
  char *end=NULL;errno=0;unsigned long n=strtoul(name,&end,10);if(errno||!end||*end||n>INT_MAX)break;int fd=(int)n;if(fd==dirfd(d))continue;struct stat st;if(fstat(fd,&st))break;
  if((uint64_t)st.st_dev==p->device&&(uint64_t)st.st_ino==p->inode){if(!S_ISSOCK(st.st_mode)||fd!=12)break;count++;}
 }
done:if(closedir(d))valid=0;return valid;
}
static int basic(void){struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};return getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&syscall(SYS_gettid)==getpid()&&single_thread()&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&!syscall(SYS_capget,&h,d)&&!d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;}
static int pinned(const struct imortal_staged_replay_client_pin_v1 *p){struct stat st;int f=fcntl(12,F_GETFD),m=fcntl(12,F_GETFL),type=0,pass=0;struct ucred peer;struct sockaddr_un address={0};socklen_t a=sizeof(type),b=sizeof(pass),c=sizeof(peer),e=sizeof(address);return basic()&&aliases(p)&&f>=0&&(f&FD_CLOEXEC)&&m>=0&&(m&O_NONBLOCK)&&!fstat(12,&st)&&S_ISSOCK(st.st_mode)&&(uint64_t)st.st_dev==p->device&&(uint64_t)st.st_ino==p->inode&&st.st_uid==p->creator_uid&&st.st_gid==p->creator_gid&&!getsockopt(12,SOL_SOCKET,SO_TYPE,&type,&a)&&a==sizeof(type)&&type==SOCK_SEQPACKET&&!getsockopt(12,SOL_SOCKET,SO_PASSCRED,&pass,&b)&&b==sizeof(pass)&&pass==1&&!getsockopt(12,SOL_SOCKET,SO_PEERCRED,&peer,&c)&&c==sizeof(peer)&&peer.pid==(pid_t)p->creator_pid&&peer.uid==p->creator_uid&&peer.gid==p->creator_gid&&!getpeername(12,(struct sockaddr *)&address,&e)&&address.sun_family==AF_UNIX;}
static int waitfor(short events,struct timespec start,struct timespec *last,unsigned timeout){for(;;){struct timespec n;if(clock_gettime(CLOCK_MONOTONIC,&n)||n.tv_sec<last->tv_sec||(n.tv_sec==last->tv_sec&&n.tv_nsec<last->tv_nsec))return 0;time_t s=n.tv_sec-start.tv_sec;long ns=n.tv_nsec-start.tv_nsec;if(ns<0){s--;ns+=1000000000;}if(s<0||s>5)return 0;uint64_t elapsed=(uint64_t)s*1000+(unsigned long)ns/1000000;if(elapsed>=timeout)return 0;*last=n;struct pollfd fd={.fd=12,.events=events};int ready=poll(&fd,1,(int)(timeout-elapsed));if(ready<0)return 0;if(fd.revents&(POLLERR|POLLHUP|POLLNVAL))return 0;if(ready&&fd.revents&events)return 1;}}
int imortal_staged_replay_client_v1_burn(struct imortal_staged_replay_client_attempt_v1 *state,const struct imortal_staged_replay_client_pin_v1 *input,const uint8_t key[32],const uint8_t digest[32],uint64_t expires){
 if(!state||atomic_exchange(&state->used,1)!=0)return 0;
 if(!input||!key||!digest||!expires||expires>INT64_MAX)return 0;
 const struct imortal_staged_replay_client_pin_v1 p=*input;
 if(!p.device||!p.inode||!p.creator_pid||p.creator_pid>INT_MAX||p.creator_pid==(unsigned)getpid()||!p.creator_uid||!p.creator_gid||!p.writer_pid||p.writer_pid>INT_MAX||p.writer_pid==(unsigned)getpid()||!p.writer_uid||!p.writer_gid||p.timeout_ms<250||p.timeout_ms>5000||!nonzero(p.scope)||!nonzero(key)||!nonzero(digest)||!pinned(&p))return 0;
 struct timespec start,last;if(clock_gettime(CLOCK_MONOTONIC,&start))return 0;last=start;struct pollfd queued={.fd=12,.events=POLLIN};if(poll(&queued,1,0)<0||queued.revents)return 0;
 uint8_t request[144]={0},hash[32];memcpy(request,"IMBR0001",8);memcpy(request+8,p.scope,32);memcpy(request+40,key,32);memcpy(request+72,digest,32);for(unsigned i=0;i<8;i++)request[111-i]=(uint8_t)(expires>>(i*8));
 if(getrandom(request+112,32,GRND_NONBLOCK)!=32||!nonzero(request+112)||!SHA256(request,144,hash)||!waitfor(POLLOUT,start,&last,p.timeout_ms)||!pinned(&p)||send(12,request,144,MSG_DONTWAIT|MSG_NOSIGNAL)!=144||!waitfor(POLLIN,start,&last,p.timeout_ms)||!pinned(&p))return 0;
 uint8_t reply[48];union{struct cmsghdr align;uint8_t bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(16*sizeof(int))];}control={0};struct iovec io={.iov_base=reply,.iov_len=48};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t n=recvmsg(12,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);if(n<0)return 0;unsigned credentials=0;int valid=1;
 for(struct cmsghdr *c=CMSG_FIRSTHDR(&message);c;c=CMSG_NXTHDR(&message,c)){
  if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS){size_t bytes=c->cmsg_len>=CMSG_LEN(0)?c->cmsg_len-CMSG_LEN(0):0;for(size_t i=0;i+sizeof(int)<=bytes;i+=sizeof(int)){int fd;memcpy(&fd,(uint8_t *)CMSG_DATA(c)+i,sizeof(fd));close(fd);}valid=0;continue;}
  if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_CREDENTIALS||c->cmsg_len!=CMSG_LEN(sizeof(struct ucred))){valid=0;continue;}
  struct ucred writer;memcpy(&writer,CMSG_DATA(c),sizeof(writer));credentials++;if(writer.pid!=(pid_t)p.writer_pid||writer.uid!=p.writer_uid||writer.gid!=p.writer_gid)valid=0;
 }
 if(!valid||credentials!=1||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||n!=48||memcmp(reply,"IMBA0001",8)||memcmp(reply+8,hash,32)||reply[40]||reply[41]||reply[42]||reply[43]!=1||reply[44]||reply[45]||reply[46]||reply[47]||!pinned(&p)||!waitfor(POLLOUT,start,&last,p.timeout_ms))return 0;
 queued.revents=0;return poll(&queued,1,0)>=0&&!queued.revents;
}
