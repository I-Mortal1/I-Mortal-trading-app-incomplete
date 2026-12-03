#define _GNU_SOURCE
/* I_Mortal disposable private namespace/root metadata fixtures, no admission. */
#include "receiver_namespace_bundle_v1.h"
#include <assert.h>
#include <fcntl.h>
#include <linux/nsfs.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static _Atomic unsigned ready,stop;
static void *worker(void *p){(void)p;atomic_store(&ready,1);while(!atomic_load(&stop))usleep(1000);return NULL;}
static void put(const char *path,const char *text){int fd=open(path,O_WRONLY|O_CLOEXEC);assert(fd>=3&&write(fd,text,strlen(text))==(ssize_t)strlen(text));assert(!close(fd));}
int main(int argc,char **argv){assert(argc==3);alarm(20);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<25);unsigned role=mode<3?mode+1:1;int base=40+(int)role*10;uid_t uid=getuid();gid_t gid=getgid();assert(uid&&gid);if(mode!=22)assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 int pair[2],hold[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&!pipe2(hold,O_CLOEXEC));pid_t parent=getpid(),target=fork();assert(target>=0);
 if(!target){close(pair[0]);close(hold[1]);assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);assert(!unshare(CLONE_NEWUSER));char text[80];int n=snprintf(text,sizeof(text),"%u %u 1\n",uid,uid);assert(n>0&&(unsigned)n<sizeof(text));put("/proc/self/uid_map",text);put("/proc/self/setgroups","deny\n");n=snprintf(text,sizeof(text),"%u %u 1\n",gid,gid);assert(n>0&&(unsigned)n<sizeof(text));put("/proc/self/gid_map",text);assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);if(mode==24){assert(!unshare(CLONE_NEWUSER));n=snprintf(text,sizeof(text),"%u %u 1\n",uid,uid);assert(n>0&&(unsigned)n<sizeof(text));put("/proc/self/uid_map",text);put("/proc/self/setgroups","deny\n");n=snprintf(text,sizeof(text),"%u %u 1\n",gid,gid);assert(n>0&&(unsigned)n<sizeof(text));put("/proc/self/gid_map",text);assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);}
 assert(!unshare(CLONE_NEWNS|CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS));assert(!mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL));assert(!mount("tmpfs",argv[2],"tmpfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,"size=1m"));if(mode!=15)assert(!mount(NULL,argv[2],NULL,MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL));
 int fds[6];fds[0]=open(argv[2],O_PATH|O_DIRECTORY|O_CLOEXEC);const char *paths[]={"/proc/self/ns/user","/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/ipc","/proc/self/ns/uts"};for(unsigned i=0;i<5;i++)fds[i+1]=open(paths[i],O_RDONLY|O_CLOEXEC);for(unsigned i=0;i<6;i++)assert(fds[i]>=3);
 char byte='P';struct iovec io={&byte,1};union {struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(fds))];} ancillary={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fds));memcpy(CMSG_DATA(c),fds,sizeof(fds));assert(sendmsg(pair[1],&message,MSG_NOSIGNAL)==1);for(unsigned i=0;i<6;i++)close(fds[i]);close(pair[1]);assert(read(hold[0],&byte,1)==0);close(hold[0]);_exit(0);}
 close(pair[1]);close(hold[0]);char byte=0;int fds[6];struct iovec io={&byte,1};union {struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(fds))];} ancillary={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};assert(recvmsg(pair[0],&message,MSG_CMSG_CLOEXEC)==1&&byte=='P'&&!(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));struct cmsghdr *c=CMSG_FIRSTHDR(&message);assert(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(fds)));memcpy(fds,CMSG_DATA(c),sizeof(fds));close(pair[0]);for(unsigned i=0;i<6;i++){assert(dup3(fds[i],base+(int)i,O_CLOEXEC)==base+(int)i);close(fds[i]);}
 struct stat st;assert(!fstat(base,&st));struct imortal_receiver_root_policy p={.root_device=st.st_dev,.root_inode=st.st_ino,.uid=uid,.gid=gid,.role=role};const unsigned indices[]={3,0,1,4,5};for(unsigned i=0;i<5;i++){assert(!fstat(base+1+(int)i,&st));p.namespace_inode[indices[i]]=st.st_ino;}int pid=open("/proc/self/ns/pid",O_RDONLY|O_CLOEXEC);assert(pid>=3&&!fstat(pid,&st));p.namespace_inode[2]=st.st_ino;close(pid);
 if(mode==5)p.uid++;
 if(mode==6)assert(!fcntl(base,F_SETFD,0));
 if(mode==7)assert(!fcntl(base+2,F_SETFD,0));
 if(mode==8)p.root_inode++;
 if(mode==9)p.namespace_inode[0]++;
 if(mode==10)p.namespace_inode[2]++;
 if(mode==11)assert(dup3(base+2,base+3,O_CLOEXEC)==base+3);
 if(mode==12||mode==13){int fd=open(mode==12?"/proc/self/ns/mnt":"/proc/self/ns/user",O_RDONLY|O_CLOEXEC);assert(fd>=3&&!fstat(fd,&st));int index=mode==12?2:1;assert(dup3(fd,base+index,O_CLOEXEC)==base+index);close(fd);p.namespace_inode[mode==12?0:3]=st.st_ino;}
 if(mode==14)assert(dup3(base+1,base,O_CLOEXEC)==base);
 if(mode==16){char path[80];assert(snprintf(path,sizeof(path),"/proc/self/fd/%d",base)>0);int fd=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(fd>=3&&dup3(fd,base,O_CLOEXEC)==base);close(fd);}
 if(mode==17)p.namespace_inode[5]=0;
 if(mode==18)p.role=2;
 if(mode==19)p.gid++;
 if(mode==20)p.root_device++;
 if(mode==21)close(base+4);
 pthread_t thread={0};if(mode==23){assert(!pthread_create(&thread,NULL,worker,NULL));while(!atomic_load(&ready))usleep(1000);}
 assert(imortal_receiver_namespace_bundle_v1_check(mode==3?4:role,mode==4?NULL:&p)==(mode<3));
 if(mode<3){for(unsigned i=0;i<6;i++)assert(fcntl(base+(int)i,F_GETFD)==FD_CLOEXEC);}
 if(mode==23){atomic_store(&stop,1);assert(!pthread_join(thread,NULL));}
 for(unsigned i=0;i<6;i++){if(fcntl(base+(int)i,F_GETFD)>=0)close(base+(int)i);}close(hold[1]);int status;assert(waitpid(target,&status,0)==target&&WIFEXITED(status)&&WEXITSTATUS(status)==0);return 0;}
