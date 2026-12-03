#define _GNU_SOURCE
#include "control_observation.h"
#include "control_exec.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <openssl/sha.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <unistd.h>
static int decimal(const unsigned char *p,size_t n,uint64_t *out){
 if(!n||n>20||(n>1&&p[0]=='0'))return 0;
 uint64_t v=0;for(size_t i=0;i<n;i++){if(p[i]<'0'||p[i]>'9'||v>(UINT64_MAX-(p[i]-'0'))/10)return 0;v=v*10+(p[i]-'0');}*out=v;return 1;
}
int imortal_control_stat_start(const unsigned char *p,size_t size,unsigned pid,unsigned parent,uint64_t *out){
 if(out)*out=0;
 if(!p||!out||size<16||size>4096||!pid||pid>INT_MAX||!parent||parent>INT_MAX||p[size-1]!='\n'||p[size-2]==' '||memchr(p,0,size))return 0;
 char prefix[32];int length=snprintf(prefix,sizeof(prefix),"%u (",pid);if(length<1||(size_t)length>=sizeof(prefix)||size<=(size_t)length||memcmp(prefix,p,(size_t)length))return 0;
 size_t close=size;while(close>(size_t)length&&p[close-1]!=')')close--;
 if(close<=(size_t)length||p[close-1]!=')'||close-1-(size_t)length>15||close+2>=size||p[close]!=' '||!((p[close+1]>='A'&&p[close+1]<='Z')||(p[close+1]>='a'&&p[close+1]<='z'))||p[close+2]!=' ')return 0;
 size_t at=close+3;unsigned field=4;uint64_t start=0;
 while(at<size-1){
  size_t begin=at;while(at<size-1&&p[at]!=' ')at++;
  size_t n=at-begin;int negative=n&&p[begin]=='-';uint64_t v=0;
  if(!decimal(p+begin+(negative?1:0),n-(negative?1:0),&v)||(negative&&(!v||v>((uint64_t)1<<63))))return 0;
  if(field==4&&(negative||v!=parent))return 0;
  if(field==20&&(negative||v!=1))return 0;
  if(field==22){if(negative||!v||v>INT64_MAX)return 0;start=v;}
  if(++field>129)return 0;
  if(at<size-1)at++;
 }
 if(at!=size-1||field!=53||!start)return 0;
 *out=start;return 1;
}
static int hex(unsigned char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;}
int imortal_control_boot_hash(const unsigned char *p,size_t n,unsigned char out[32]){
 if(!out)return 0;
 memset(out,0,32);if(!p||n!=37||p[36]!='\n')return 0;
 unsigned char uuid[16],bytes[sizeof("I-MORTAL:KERNEL-BOOT-ID:V1")+16],digest[32];unsigned count=0,nonzero=0;
 for(unsigned i=0;i<36;){if(i==8||i==13||i==18||i==23){if(p[i++]!='-')return 0;continue;}int a=hex(p[i++]),b=hex(p[i++]);if(a<0||b<0||count>=16)return 0;uuid[count]=(unsigned char)(a*16+b);nonzero|=uuid[count++];}
 if(count!=16||!nonzero)return 0;
 static const char domain[]="I-MORTAL:KERNEL-BOOT-ID:V1";memcpy(bytes,domain,sizeof(domain));memcpy(bytes+sizeof(domain),uuid,16);if(!SHA256(bytes,sizeof(bytes),digest))return 0;memcpy(out,digest,32);return 1;
}
static int filesystem(int fd,long magic){struct statfs fs;return !fstatfs(fd,&fs)&&fs.f_type==magic;}
static int read_public(int dir,const char *name,unsigned char *out,size_t maximum,size_t *length){
 int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return 0;
 struct stat st;size_t used=0;int valid=0;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||!filesystem(fd,0x9fa0))goto done;
 for(size_t count=0;count<=maximum;count++){ssize_t got=read(fd,out+used,maximum+1-used);if(got<0)goto done;if(!got){valid=used<=maximum;break;}used+=(size_t)got;if(used>maximum)break;}
done:if(close(fd))valid=0;if(valid)*length=used;return valid;
}
static int basic(void){
 if(imortal_runtime_guard_owner()==0||!getuid()||!getgid()||getuid()!=geteuid()||getgid()!=getegid()||syscall(SYS_gettid)!=getpid()||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return 0;
 struct __user_cap_header_struct header={.version=_LINUX_CAPABILITY_VERSION_3,.pid=0};struct __user_cap_data_struct data[2]={{0}};
 return !syscall(SYS_capget,&header,data)&&!data[0].effective&&!data[0].permitted&&!data[0].inheritable&&!data[1].effective&&!data[1].permitted&&!data[1].inheritable;
}
static int snapshot(struct imortal_control_observation *a){
 memset(a,0,sizeof(*a));if(!basic())return 0;
 a->actor_pid=(unsigned)getpid();a->parent_pid=(unsigned)getppid();a->root.uid=getuid();a->root.gid=getgid();a->root.role=IMORTAL_ROOT_NATIVE_CONTROL;
 int root=-1,proc=-1,self=-1;int valid=0;struct stat st;
 root=open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(root<0||fstat(root,&st)||!S_ISDIR(st.st_mode))goto done;a->root.root_device=st.st_dev;a->root.root_inode=st.st_ino;
 proc=open("/proc",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(proc<0||!filesystem(proc,0x9fa0))goto done;
 self=openat(proc,"self",O_RDONLY|O_DIRECTORY|O_CLOEXEC);if(self<0||!filesystem(self,0x9fa0))goto done;
 unsigned char stat_bytes[4097],boot[38];size_t n=0;
 if(!read_public(self,"stat",stat_bytes,4096,&n)||!imortal_control_stat_start(stat_bytes,n,a->actor_pid,a->parent_pid,&a->process_start_ticks)||!read_public(proc,"sys/kernel/random/boot_id",boot,37,&n)||!imortal_control_boot_hash(boot,n,a->boot_id_hash))goto done;
 const char *names[]={"ns/mnt","ns/net","ns/pid","ns/user","ns/ipc","ns/uts"};
 for(unsigned i=0;i<6;i++){int fd=openat(self,names[i],O_RDONLY|O_CLOEXEC);if(fd<0)goto done;int ok=!fstat(fd,&st)&&filesystem(fd,0x6e736673)&&st.st_ino;if(ok)a->root.namespace_inode[i]=st.st_ino;if(close(fd)||!ok)goto done;}
 int type=0,pass=0,flags=fcntl(7,F_GETFD);socklen_t t=sizeof(type),p=sizeof(pass),c=sizeof(struct ucred),s=sizeof(struct sockaddr_un);struct ucred creator;struct sockaddr_un peer={0};struct pollfd pending={.fd=7,.events=POLLIN|POLLRDHUP};
 if(flags<0||fstat(7,&st)||!S_ISSOCK(st.st_mode)||getsockopt(7,SOL_SOCKET,SO_TYPE,&type,&t)||t!=sizeof(type)||type!=SOCK_SEQPACKET||getsockopt(7,SOL_SOCKET,SO_PASSCRED,&pass,&p)||p!=sizeof(pass)||pass!=1||getsockopt(7,SOL_SOCKET,SO_PEERCRED,&creator,&c)||c!=sizeof(creator)||creator.pid<=0||creator.pid==getpid()||!creator.uid||!creator.gid||getpeername(7,(struct sockaddr *)&peer,&s)||peer.sun_family!=AF_UNIX||poll(&pending,1,0)<0||(pending.revents&(POLLHUP|POLLRDHUP|POLLERR|POLLNVAL)))goto done;
 a->bootstrap_flags=(unsigned)flags;a->bootstrap_device=st.st_dev;a->bootstrap_inode=st.st_ino;a->bootstrap_creator_pid=(unsigned)creator.pid;a->bootstrap_creator_uid=creator.uid;a->bootstrap_creator_gid=creator.gid;
 if(!a->root.root_device||!a->root.root_inode||!a->bootstrap_inode||!basic()||a->actor_pid!=(unsigned)getpid()||a->parent_pid!=(unsigned)getppid()||a->root.uid!=getuid()||a->root.gid!=getgid())goto done;
 valid=1;
done:if(self>=0&&close(self))valid=0;if(proc>=0&&close(proc))valid=0;if(root>=0&&close(root))valid=0;return valid;
}
int imortal_control_observe(struct imortal_control_observation *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));struct imortal_control_observation first,second;if(!snapshot(&first)||!snapshot(&second)||memcmp(&first,&second,sizeof(first)))return 0;*out=first;return 1;
}
