#define _GNU_SOURCE
#include "provider_staged_spawn.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>
#include <linux/magic.h>
#include <linux/capability.h>
#include <sys/vfs.h>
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
static int record(struct imortal_provider_staged_child *s){
 int fds[]={s->child.pidfd,s->child.bootstrap,s->readiness};
 for(unsigned i=0;i<3;i++){struct stat st;if(fds[i]<3||fstat(fds[i],&st)||fcntl(fds[i],F_GETFD)!=FD_CLOEXEC)return 0;s->device[i]=st.st_dev;s->inode[i]=st.st_ino;}
 return 1;
}
static int intact(const struct imortal_provider_staged_child *s){
 int fds[]={s->child.pidfd,s->child.bootstrap,s->readiness};
 for(unsigned i=0;i<3;i++){struct stat st;if(fds[i]<3||fstat(fds[i],&st)||fcntl(fds[i],F_GETFD)!=FD_CLOEXEC||(uint64_t)st.st_dev!=s->device[i]||(uint64_t)st.st_ino!=s->inode[i])return 0;for(unsigned j=0;j<i;j++)if(fds[j]==fds[i])return 0;}
 int mode=fcntl(s->child.bootstrap,F_GETFL),ready=fcntl(s->readiness,F_GETFL),type=0,pass=0;socklen_t n=sizeof(type),m=sizeof(pass);struct stat st;
 return mode>=0&&(mode&O_ACCMODE)==O_WRONLY&&(mode&O_NONBLOCK)&&ready>=0&&(ready&O_NONBLOCK)&&!fstat(s->child.bootstrap,&st)&&S_ISFIFO(st.st_mode)&&!getsockopt(s->readiness,SOL_SOCKET,SO_TYPE,&type,&n)&&n==sizeof(type)&&type==SOCK_SEQPACKET&&!getsockopt(s->readiness,SOL_SOCKET,SO_PASSCRED,&pass,&m)&&m==sizeof(pass)&&pass==1;
}
int imortal_provider_staged_spawn(struct imortal_provider_staged_child *s,unsigned role,const uint8_t scope[32],int (*stage)(unsigned,void *),void *context){
 if(!s||s->used)return -1;
 s->used=1;s->owner=getpid();s->notice_consumed=0;s->child=(struct imortal_provider_child){-1,-1,-1};s->readiness=-1;
 unsigned nonzero=0;if(scope)for(unsigned i=0;i<32;i++)nonzero|=scope[i];
 if(!scope||!nonzero||!stage||role<1||role>3||!basic())return -1;
 struct sigaction action;if(sigaction(SIGCHLD,NULL,&action)||action.sa_handler==SIG_IGN||(action.sa_flags&SA_NOCLDWAIT))return -1;
 s->role=role;s->uid=getuid();s->gid=getgid();memcpy(s->scope,scope,32);
 int barrier[2],pair[2];if(pipe2(barrier,O_CLOEXEC))return -1;
 if(fcntl(barrier[1],F_SETFL,O_NONBLOCK)||socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)){close(barrier[0]);close(barrier[1]);return -1;}
 int one=1;if(setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))){close(barrier[0]);close(barrier[1]);close(pair[0]);close(pair[1]);return -1;}
 pid_t parent=getpid();int pidfd=-1;struct clone_args args={.flags=CLONE_PIDFD,.pidfd=(uint64_t)(uintptr_t)&pidfd,.exit_signal=SIGCHLD};long child=syscall(SYS_clone3,&args,sizeof(args));
 if(child<0){close(barrier[0]);close(barrier[1]);close(pair[0]);close(pair[1]);return -1;}
 if(!child){
  close(barrier[1]);close(pair[0]);if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||stage(role,context)!=1||getppid()!=parent||!basic())_exit(126);
  int death=0;if(prctl(PR_GET_PDEATHSIG,&death)||death!=SIGKILL)_exit(126);
  uint8_t notice[48]={0};memcpy(notice,"IMST0001",8);notice[11]=(uint8_t)role;memcpy(notice+16,scope,32);
  if(send(pair[1],notice,sizeof(notice),MSG_DONTWAIT|MSG_NOSIGNAL)!=(ssize_t)sizeof(notice))_exit(126);
  close(pair[1]);unsigned char release=0;ssize_t count=read(barrier[0],&release,1);close(barrier[0]);if(count!=1||release!=1||getppid()!=parent)_exit(126);
  s->child=(struct imortal_provider_child){0,-1,-1};s->readiness=-1;return 0;
 }
 close(barrier[0]);close(pair[1]);s->child=(struct imortal_provider_child){(pid_t)child,pidfd,barrier[1]};s->readiness=pair[0];
 return record(s)&&intact(s)?1:-1;
}
int imortal_provider_staged_ready(struct imortal_provider_staged_child *s){
 if(!s||!s->used||getpid()!=s->owner||!basic()||s->notice_consumed||s->child.pid<=0||getuid()!=s->uid||getgid()!=s->gid||!intact(s))return 0;
 uint8_t bytes[49]={0};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(struct ucred))];} ancillary;
 memset(&ancillary,0,sizeof(ancillary));struct iovec io={bytes,sizeof(bytes)};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};
 ssize_t count=recvmsg(s->readiness,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);if(count<0)return 0;s->notice_consumed=1;
 if(count!=48||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||message.msg_controllen!=CMSG_SPACE(sizeof(struct ucred)))return 0;
 struct cmsghdr *c=CMSG_FIRSTHDR(&message);struct ucred writer;
 if(!c||c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_CREDENTIALS||c->cmsg_len!=CMSG_LEN(sizeof(writer))||CMSG_NXTHDR(&message,c))return 0;
 memcpy(&writer,CMSG_DATA(c),sizeof(writer));uint8_t expected[48]={0};memcpy(expected,"IMST0001",8);expected[11]=(uint8_t)s->role;memcpy(expected+16,s->scope,32);
 return writer.pid==s->child.pid&&writer.uid==s->uid&&writer.gid==s->gid&&!memcmp(bytes,expected,48)&&intact(s);
}
