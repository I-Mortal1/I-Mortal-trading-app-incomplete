#define _GNU_SOURCE
/* I_Mortal actual stage adapter and verified SDK-layout fixture; no admission. */
#include "receiver_namespace_enter_v1.h"
#include "receiver_staged_factory_v2.h"
#include "provider_staged_spawn.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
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
static unsigned mode,setns_calls;static int issuer_hold;static int control_peer=-1;static struct imortal_receiver_root_policy policy;static _Atomic unsigned *progress;
int __real_chroot(const char *);
int __wrap_chroot(const char *path){if(mode==19){errno=EPERM;return -1;}return __real_chroot(path);}
int __real_setns(int,int);
int __wrap_setns(int fd,int type){if(mode==16&&++setns_calls==2){errno=EPERM;return -1;}return __real_setns(fd,type);}
static void put(const char *path,const char *text){int fd=open(path,O_WRONLY|O_CLOEXEC);assert(fd>=3&&write(fd,text,strlen(text))==(ssize_t)strlen(text));assert(!close(fd));}
static int stage(unsigned role,void *opaque){assert(opaque==progress);close(issuer_hold);if(control_peer>=3)close(control_peer);int base=40+(int)role*10;
 if(mode!=12){int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);}
 if(mode==20){for(unsigned other=1;other<=3;other++){int destination=40+(int)other*10;if(destination!=base){for(int i=0;i<6;i++)assert(dup3(base+i,destination+i,O_CLOEXEC)==destination+i);}}}
 if(mode==22)assert(dup3(base,20,O_CLOEXEC)==20);
 if(mode==4)assert(!fcntl(base+1,F_SETFD,0));
 if(mode==5)policy.namespace_inode[2]++;
 if(mode==6)assert(dup3(base+1,base,O_CLOEXEC)==base);
 if(mode==7)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=3);
 if(mode==8)assert(dup3(base,99,O_CLOEXEC)==99);
 if(mode==9)assert(dup3(base+1,99,O_CLOEXEC)==99);
 if(mode==10)policy.root_inode++;
 if(mode==15)assert(!imortal_receiver_native_stage_v2(role,NULL));
 struct imortal_receiver_sealed_plan_v2 plan={.root=policy};memset(plan.executable_sha256,1,32);memset(plan.bootstrap_sha256,2,32);if(mode==24)memset(plan.executable_sha256,0,32);if(mode==25)memcpy(plan.bootstrap_sha256,plan.executable_sha256,32);
 atomic_store(progress,1);int entered=imortal_receiver_native_stage_v2(mode==14?4:role,mode==13?NULL:&plan);atomic_store(progress,2+(unsigned)entered);
 if(entered&&mode==3)assert(!imortal_receiver_native_stage_v2(role,&plan));
 return entered;
}
int main(int argc,char **argv){assert(argc==4);alarm(20);mode=(unsigned)atoi(argv[1]);assert(mode<26);unsigned role=mode<3?mode+1:mode==21?3:1;int base=40+(int)role*10;uid_t uid=getuid();gid_t gid=getgid();assert(uid&&gid);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
 int pair[2],hold[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)&&!pipe2(hold,O_CLOEXEC));pid_t parent=getpid(),target=fork();assert(target>=0);
 if(!target){close(pair[0]);close(hold[1]);assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);assert(!unshare(CLONE_NEWUSER));char text[80];int n=snprintf(text,sizeof(text),"%u %u 1\n",mode==18?0:uid,uid);assert(n>0&&(unsigned)n<sizeof(text));put("/proc/self/uid_map",text);put("/proc/self/setgroups","deny\n");n=snprintf(text,sizeof(text),"%u %u 1\n",mode==18?0:gid,gid);assert(n>0&&(unsigned)n<sizeof(text));put("/proc/self/gid_map",text);assert(!prctl(PR_SET_PDEATHSIG,SIGKILL)&&getppid()==parent);
 assert(!unshare(CLONE_NEWNS|CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS));assert(!mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL));assert(!mount("tmpfs",argv[2],"tmpfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,"size=1m"));if(mode!=17){char proc[4096];int size=snprintf(proc,sizeof(proc),"%s/proc",argv[2]);assert(size>0&&(unsigned)size<sizeof(proc)&&!mkdir(proc,0700));assert(!mount("/proc",proc,NULL,MS_BIND|MS_REC,NULL));}const char *writable[]={"dev","tmp","state"};for(unsigned i=0;i<3;i++){char destination[4096];int size=snprintf(destination,sizeof(destination),"%s/%s",argv[2],writable[i]);assert(size>0&&(unsigned)size<sizeof(destination)&&!mkdir(destination,0700));assert(!mount("tmpfs",destination,"tmpfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,"size=1m"));}
 const char *runtime[]={"opt","lib","lib64","etc","usr"};for(unsigned i=0;i<(role==1?5u:4u);i++){if(mode==23&&i==3)continue;char destination[4096],source[4096];int a=snprintf(destination,sizeof(destination),"%s/%s",argv[2],runtime[i]),b=snprintf(source,sizeof(source),"%s/%s",argv[3],runtime[i]);assert(a>0&&(unsigned)a<sizeof(destination)&&b>0&&(unsigned)b<sizeof(source)&&!mkdir(destination,0700));assert(!mount(source,destination,NULL,MS_BIND|MS_REC,NULL));assert(!mount(NULL,destination,NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV,NULL));}
 if(mode!=11)assert(!mount(NULL,argv[2],NULL,MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV|MS_NOEXEC,NULL));
 int fds[6];fds[0]=open(argv[2],O_PATH|O_DIRECTORY|O_CLOEXEC);const char *paths[]={"/proc/self/ns/user","/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/ipc","/proc/self/ns/uts"};for(unsigned i=0;i<5;i++)fds[i+1]=open(paths[i],O_RDONLY|O_CLOEXEC);for(unsigned i=0;i<6;i++)assert(fds[i]>=3);
 char byte='P';struct iovec io={&byte,1};union {struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(fds))];} ancillary={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fds));memcpy(CMSG_DATA(c),fds,sizeof(fds));assert(sendmsg(pair[1],&message,MSG_NOSIGNAL)==1);for(unsigned i=0;i<6;i++)close(fds[i]);close(pair[1]);assert(read(hold[0],&byte,1)==0);close(hold[0]);_exit(0);}
 close(pair[1]);close(hold[0]);char byte=0;int fds[6];struct iovec io={&byte,1};union {struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(fds))];} ancillary={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};assert(recvmsg(pair[0],&message,MSG_CMSG_CLOEXEC)==1&&byte=='P'&&!(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));struct cmsghdr *c=CMSG_FIRSTHDR(&message);assert(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(fds)));memcpy(fds,CMSG_DATA(c),sizeof(fds));close(pair[0]);for(unsigned i=0;i<6;i++){assert(dup3(fds[i],base+(int)i,O_CLOEXEC)==base+(int)i);close(fds[i]);}
 struct stat st;assert(!fstat(base,&st));policy=(struct imortal_receiver_root_policy){.root_device=st.st_dev,.root_inode=st.st_ino,.uid=uid,.gid=gid,.role=role};const unsigned indices[]={3,0,1,4,5};for(unsigned i=0;i<5;i++){assert(!fstat(base+1+(int)i,&st));policy.namespace_inode[indices[i]]=st.st_ino;}int pid=open("/proc/self/ns/pid",O_RDONLY|O_CLOEXEC);assert(pid>=3&&!fstat(pid,&st));policy.namespace_inode[2]=st.st_ino;close(pid);
 if(mode==21){int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));assert(dup3(pair[0],10,O_CLOEXEC)==10);close(pair[0]);control_peer=pair[1];assert(send(control_peer,"PUBLIC",6,MSG_NOSIGNAL)==6);}
 progress=mmap(NULL,3*sizeof(*progress),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(progress!=MAP_FAILED);for(unsigned i=0;i<3;i++)atomic_init(progress+i,0);issuer_hold=hold[1];struct imortal_provider_staged_child child={0};uint8_t scope[32]={7};int spawned=imortal_provider_staged_spawn(&child,role,scope,stage,progress);if(!spawned){if(mode==21){char bytes[6];assert(fcntl(10,F_GETFD)==FD_CLOEXEC&&recv(10,bytes,6,MSG_PEEK|MSG_DONTWAIT)==6&&!memcmp(bytes,"PUBLIC",6));}atomic_fetch_add(progress+2,1);_exit(0);}assert(spawned==1);int observed=0;for(unsigned i=0;i<1000;i++){observed=imortal_provider_staged_ready(&child);if(observed||child.notice_consumed)break;usleep(1000);}unsigned success=mode<4||mode==20||mode==21;assert(observed==(int)success&&!atomic_load(progress+2));if(success){unsigned char release=1;assert(write(child.child.bootstrap,&release,1)==1);}int status;assert(waitpid(child.child.pid,&status,0)==child.child.pid&&WIFEXITED(status)&&WEXITSTATUS(status)==(success?0:126));assert(atomic_load(progress+2)==success);if((mode>=16&&mode<=19)||mode==23)assert(atomic_load(progress)==1);close(child.child.pidfd);close(child.child.bootstrap);close(child.readiness);if(control_peer>=3){close(control_peer);close(10);}for(unsigned i=0;i<6;i++)close(base+(int)i);close(hold[1]);assert(waitpid(target,&status,0)==target&&WIFEXITED(status)&&WEXITSTATUS(status)==0);assert(!munmap(progress,3*sizeof(*progress)));return 0;}
