#define _GNU_SOURCE
#include "admission_acceptor_v1.h"
#include "runtime_guard.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <poll.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
static atomic_uint attempted;
static int basic(void){
 struct __user_cap_header_struct h={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct d[2]={{0}};struct rlimit core;
 return getuid()!=0&&getgid()!=0&&getuid()==geteuid()&&getgid()==getegid()&&syscall(SYS_gettid)==getpid()&&
  imortal_runtime_guard_owner()!=0&&prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1&&prctl(PR_GET_DUMPABLE,0,0,0,0)==0&&
  !getrlimit(RLIMIT_CORE,&core)&&core.rlim_cur==0&&core.rlim_max==0&&!syscall(SYS_capget,&h,d)&&
  !d[0].effective&&!d[0].permitted&&!d[0].inheritable&&!d[1].effective&&!d[1].permitted&&!d[1].inheritable;
}
static int stamp(uint64_t *value){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000||
  (uint64_t)t.tv_sec>(UINT64_MAX-999999999)/1000000000)return 0;
 *value=(uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;return 1;
}
static int address(int fd,const struct imortal_admission_listener_pin_v1 *p,int peer){
 struct sockaddr_storage ss={0};socklen_t n=sizeof(ss);
 if((peer?getpeername(fd,(struct sockaddr *)&ss,&n):getsockname(fd,(struct sockaddr *)&ss,&n))||ss.ss_family!=p->family)return 0;
 if(p->family==AF_INET){struct sockaddr_in *a=(struct sockaddr_in *)&ss;
  return n==sizeof(*a)&&a->sin_port!=0&&(peer||((uint16_t)ntohs(a->sin_port)==p->port&&!memcmp(&a->sin_addr,p->address,4)));}
 if(p->family==AF_INET6){struct sockaddr_in6 *a=(struct sockaddr_in6 *)&ss;
  return n==sizeof(*a)&&a->sin6_port!=0&&!a->sin6_scope_id&&!a->sin6_flowinfo&&
   (peer||((uint16_t)ntohs(a->sin6_port)==p->port&&!memcmp(&a->sin6_addr,p->address,16)));}
 return 0;
}
static int socket_ok(int fd,const struct imortal_admission_listener_pin_v1 *p,int listener){
 struct stat st;int flags=fcntl(fd,F_GETFD),mode=fcntl(fd,F_GETFL),type=0,protocol=0,accepting=-1,error=-1,reuse=-1;socklen_t n=sizeof(int);
 if(flags<0||!(flags&FD_CLOEXEC)||mode<0||!(mode&O_NONBLOCK)||(mode&O_ACCMODE)!=O_RDWR||
  fstat(fd,&st)||!S_ISSOCK(st.st_mode)||st.st_uid!=p->uid||st.st_gid!=p->gid||
  getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n)||n!=sizeof(type)||type!=SOCK_STREAM)return 0;
 n=sizeof(int);if(getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&n)||n!=sizeof(int)||protocol!=IPPROTO_TCP)return 0;
 n=sizeof(int);if(getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&accepting,&n)||n!=sizeof(int)||accepting!=listener)return 0;
 n=sizeof(int);if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n)||n!=sizeof(int)||error)return 0;
 if(listener){n=sizeof(int);if((uint64_t)st.st_dev!=p->device||st.st_ino!=p->inode||
  getsockopt(fd,SOL_SOCKET,SO_REUSEPORT,&reuse,&n)||n!=sizeof(int)||reuse)return 0;}
 if(!address(fd,p,0)||(!listener&&!address(fd,p,1)))return 0;
 struct pollfd activity={.fd=fd,.events=POLLIN|POLLRDHUP};
 return poll(&activity,1,0)>=0&&!(activity.revents&(POLLERR|POLLHUP|POLLNVAL|POLLRDHUP));
}
static int state(const struct imortal_admission_listener_pin_v1 *p,int connection){
 const int inventory[]={3,connection};return basic()&&!imortal_runtime_guard_null_standard_streams()&&
  !imortal_runtime_guard_inherited_descriptors(inventory,connection<0?1:2)&&socket_ok(3,p,1)&&
  (connection<0||socket_ok(connection,p,0));
}
static int accept_core(const struct imortal_admission_listener_pin_v1 *input,imortal_admission_listener_current_v1 current,void *context,uint64_t inherited,int use_inherited){
 if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)||!input||!current)return -1;
 const struct imortal_admission_listener_pin_v1 p=*input;unsigned scope=0,ip=0;
 for(unsigned i=0;i<32;i++)scope|=p.scope[i];
 for(unsigned i=0;i<16;i++){if(p.family==AF_INET&&i>=4&&p.address[i])return -1;if(i<(p.family==AF_INET?4U:16U))ip|=p.address[i];}
 if(!p.device||!p.inode||!p.uid||!p.gid||p.uid!=getuid()||p.gid!=getgid()||!p.port||!scope||!ip||
  (p.family!=AF_INET&&p.family!=AF_INET6)||p.timeout_ms<250||p.timeout_ms>5000||!state(&p,-1))return -1;
 uint64_t start=0,now=0,end=0;if(!stamp(&start)||start>UINT64_MAX-(uint64_t)p.timeout_ms*1000000)return -1;
 end=start+(uint64_t)p.timeout_ms*1000000;
 if(use_inherited){if(inherited<=start||inherited>end)return -1;end=inherited;}
 if(current(p,context)!=1||!state(&p,-1)||!stamp(&now)||now<start||now>=end)return -1;
 struct pollfd ready={.fd=3,.events=POLLIN};int wait=(int)((end-now+999999)/1000000);
 if(poll(&ready,1,wait)!=1||ready.revents!=POLLIN||!state(&p,-1)||!stamp(&now)||now<start||now>=end)return -1;
 int fd=accept4(3,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);if(fd<0)return -1;
 if(fd<4){(void)close(fd);return -1;}
 if(!state(&p,fd)||!stamp(&now)||now<start||now>=end||current(p,context)!=1||!state(&p,fd)||
  !stamp(&now)||now<start||now>=end){(void)close(fd);return -1;}
 return fd;
}
int imortal_admission_accept_once_v1(const struct imortal_admission_listener_pin_v1 *p,imortal_admission_listener_current_v1 current,void *context){return accept_core(p,current,context,0,0);}
int imortal_admission_accept_before_v1(const struct imortal_admission_listener_pin_v1 *p,imortal_admission_listener_current_v1 current,void *context,uint64_t end){return accept_core(p,current,context,end,1);}

static atomic_uint map_attempted;
static void put(uint8_t *p,uint64_t value,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(value>>(8*i));}
static int close_owned(int *fd){if(*fd<0)return 1;int owned=*fd;*fd=-1;return close(owned)==0;}
static int time_namespace(struct stat *metadata){
 int fd=open("/proc/self/ns/time",O_RDONLY|O_CLOEXEC);if(fd<0)return 0;
 struct statfs fs;int good=fstat(fd,metadata)==0&&metadata->st_dev&&metadata->st_ino&&fstatfs(fd,&fs)==0&&fs.f_type==NSFS_MAGIC;
 int closed=close_owned(&fd);return good&&closed;
}
static int same_namespace(const struct stat *expected){struct stat actual;return time_namespace(&actual)&&actual.st_dev==expected->st_dev&&actual.st_ino==expected->st_ino;}
static int accepted_identity(int fd,const struct imortal_admission_listener_pin_v1 *p,const struct stat *expected){
 struct stat st;return socket_ok(fd,p,0)&&!fstat(fd,&st)&&st.st_dev==expected->st_dev&&st.st_ino==expected->st_ino&&st.st_uid==expected->st_uid&&st.st_gid==expected->st_gid;
}
static int capsule_identity(int fd,const struct stat *expected,const struct imortal_admission_capsule_v1 *capsule){
 struct stat st;struct statfs fs;uint8_t raw[192];int flags=fcntl(fd,F_GETFD),mode=fcntl(fd,F_GETFL);
 return flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDONLY&&!(mode&O_PATH)&&
  fcntl(fd,F_GET_SEALS)==(F_SEAL_SEAL|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_WRITE)&&!fstat(fd,&st)&&
  st.st_dev==expected->st_dev&&st.st_ino==expected->st_ino&&S_ISREG(st.st_mode)&&(st.st_mode&07777)==0400&&
  st.st_uid==getuid()&&st.st_gid==getgid()&&!st.st_nlink&&st.st_size==192&&!fstatfs(fd,&fs)&&fs.f_type==TMPFS_MAGIC&&
  pread(fd,raw,sizeof(raw),0)==(ssize_t)sizeof(raw)&&!memcmp(raw,capsule->bytes,sizeof(raw));
}
static int map_state(const struct imortal_admission_listener_pin_v1 *p,int accepted,int capsule_fd,const struct stat *socket_id,const struct stat *file_id,const struct imortal_admission_capsule_v1 *capsule,int mapped){
 const int before[]={3,4,capsule_fd},after[]={3,4};
 return basic()&&!imortal_runtime_guard_null_standard_streams()&&
  !imortal_runtime_guard_inherited_descriptors(mapped?after:before,mapped?2:3)&&
  (mapped||socket_ok(3,p,1))&&accepted_identity(accepted,p,socket_id)&&capsule_identity(capsule_fd,file_id,capsule);
}
int imortal_admission_accept_map_once_v1(const struct imortal_admission_listener_pin_v1 *input,imortal_admission_listener_current_v1 listener_current,imortal_admission_handoff_current_v1 handoff_current,void *context,struct imortal_admission_capsule_v1 *output){
 if(atomic_exchange_explicit(&map_attempted,1,memory_order_relaxed)||!input||!output)return 0;
 uintptr_t a=(uintptr_t)input,b=(uintptr_t)output;
 if(a>UINTPTR_MAX-sizeof(*input)||b>UINTPTR_MAX-sizeof(*output)||(a<b+sizeof(*output)&&b<a+sizeof(*input)))return 0;
 const struct imortal_admission_listener_pin_v1 p=*input;memset(output,0,sizeof(*output));
 if(!listener_current||!handoff_current||p.timeout_ms<250||p.timeout_ms>5000)return 0;
 uint64_t start=0,end=0,now=0;if(!stamp(&start)||start>UINT64_MAX-(uint64_t)p.timeout_ms*1000000)return 0;
 end=start+(uint64_t)p.timeout_ms*1000000;
 int connection=imortal_admission_accept_before_v1(&p,listener_current,context,end),writer=-1,directory=-1,reader=-1;
 if(connection<0)return 0;
 struct stat socket_id,ns_id,file_id;struct imortal_admission_capsule_v1 capsule={{0}};
 if(connection!=4||fstat(connection,&socket_id)||!time_namespace(&ns_id)||!state(&p,connection)||!stamp(&now)||now<start||now>=end)goto denied;
 uint8_t *raw=capsule.bytes;memcpy(raw,"IMAH0001",8);put(raw+8,(uint64_t)socket_id.st_dev,8);put(raw+16,socket_id.st_ino,8);
 put(raw+24,socket_id.st_uid,4);put(raw+28,socket_id.st_gid,4);put(raw+32,p.family,4);put(raw+36,p.port,4);
 memcpy(raw+48,p.address,16);memcpy(raw+80,p.scope,32);put(raw+112,start,8);put(raw+120,end,8);put(raw+128,(uint32_t)getpid(),4);
 put(raw+136,(uint64_t)ns_id.st_dev,8);put(raw+144,ns_id.st_ino,8);
 struct sockaddr_storage peer={0};socklen_t peer_size=sizeof(peer);if(getpeername(connection,(struct sockaddr *)&peer,&peer_size))goto denied;
 if(p.family==AF_INET){struct sockaddr_in *v=(struct sockaddr_in *)&peer;put(raw+40,ntohs(v->sin_port),4);memcpy(raw+64,&v->sin_addr,4);}
 else {struct sockaddr_in6 *v=(struct sockaddr_in6 *)&peer;put(raw+40,ntohs(v->sin6_port),4);memcpy(raw+64,&v->sin6_addr,16);}
 if(handoff_current(capsule,context)!=1||!state(&p,connection)||!accepted_identity(connection,&p,&socket_id)||!same_namespace(&ns_id)||!stamp(&now)||now<start||now>=end)goto denied;
 writer=memfd_create("imortal-public-admission-handoff",MFD_CLOEXEC|MFD_ALLOW_SEALING);
 if(writer!=5||write(writer,raw,192)!=192||fchmod(writer,0400)||fcntl(writer,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_WRITE)||fstat(writer,&file_id))goto denied;
 directory=open("/proc/self/fd",O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);struct statfs proc;
 if(directory!=6||fstatfs(directory,&proc)||proc.f_type!=PROC_SUPER_MAGIC)goto denied;
 reader=openat(directory,"5",O_RDONLY|O_CLOEXEC|O_NONBLOCK);
 if(reader!=7||!capsule_identity(reader,&file_id,&capsule))goto denied;
 if(!close_owned(&writer)||!close_owned(&directory)||!map_state(&p,connection,reader,&socket_id,&file_id,&capsule,0))goto denied;
 if(handoff_current(capsule,context)!=1||!map_state(&p,connection,reader,&socket_id,&file_id,&capsule,0)||!same_namespace(&ns_id)||!stamp(&now)||now<start||now>=end)goto denied;
 /* Irreversible role transition. No return is safe after this point fails. */
 if(close(3)||dup3(connection,3,O_CLOEXEC)!=3||!close_owned(&connection)||dup3(reader,4,O_CLOEXEC)!=4||!close_owned(&reader))_exit(126);
 if(!map_state(&p,3,4,&socket_id,&file_id,&capsule,1)||handoff_current(capsule,context)!=1||
  !map_state(&p,3,4,&socket_id,&file_id,&capsule,1)||!same_namespace(&ns_id)||!stamp(&now)||now<start||now>=end)_exit(126);
 *output=capsule;return 1;
denied:
 (void)close_owned(&reader);(void)close_owned(&directory);(void)close_owned(&writer);(void)close_owned(&connection);
 memset(output,0,sizeof(*output));return 0;
}

static atomic_uint read_attempted;
static uint64_t take(const uint8_t *p,unsigned n){uint64_t value=0;for(unsigned i=0;i<n;i++)value=(value<<8)|p[i];return value;}
static int read_state(const struct imortal_admission_capsule_pin_v1 *pin){
 const uint8_t *raw=pin->expected.bytes;const int inventory[]={3,4};uint64_t now=0;
 if(!pin->device||!pin->inode||memcmp(raw,"IMAH0001",8)||!basic()||imortal_runtime_guard_null_standard_streams()||
  imortal_runtime_guard_inherited_descriptors(inventory,2))return 0;
 for(unsigned i=44;i<48;i++)if(raw[i])return 0;
 for(unsigned i=132;i<136;i++)if(raw[i])return 0;
 for(unsigned i=152;i<192;i++)if(raw[i])return 0;
 uint64_t start=take(raw+112,8),end=take(raw+120,8);
 if(!start||end<=start||end-start<250000000||end-start>5000000000||((end-start)%1000000)||
  take(raw+128,4)!=(uint32_t)getpid()||!stamp(&now)||now<start||now>=end)return 0;
 struct stat ns={.st_dev=(dev_t)take(raw+136,8),.st_ino=(ino_t)take(raw+144,8)};
 if(!ns.st_dev||!ns.st_ino||!same_namespace(&ns))return 0;
 struct imortal_admission_listener_pin_v1 socket_pin={.uid=(uint32_t)take(raw+24,4),.gid=(uint32_t)take(raw+28,4),.family=(uint16_t)take(raw+32,4),.port=(uint16_t)take(raw+36,4)};
 if(!socket_pin.uid||!socket_pin.gid||take(raw+32,4)!=socket_pin.family||take(raw+36,4)!=socket_pin.port||
  !socket_pin.port||!take(raw+40,4)||take(raw+40,4)>65535||
  (socket_pin.family!=AF_INET&&socket_pin.family!=AF_INET6))return 0;
 memcpy(socket_pin.address,raw+48,16);unsigned local=0,peer=0,scope=0;
 for(unsigned i=0;i<16;i++){
  if(socket_pin.family==AF_INET&&i>=4&&(raw[48+i]||raw[64+i]))return 0;
  local|=raw[48+i];peer|=raw[64+i];
 }
 for(unsigned i=80;i<112;i++)scope|=raw[i];
 struct stat socket_id={.st_dev=(dev_t)take(raw+8,8),.st_ino=(ino_t)take(raw+16,8),.st_uid=socket_pin.uid,.st_gid=socket_pin.gid};
 struct stat file_id={.st_dev=(dev_t)pin->device,.st_ino=(ino_t)pin->inode};
 if(!local||!peer||!scope||!socket_id.st_dev||!socket_id.st_ino||!accepted_identity(3,&socket_pin,&socket_id)||
  !capsule_identity(4,&file_id,&pin->expected))return 0;
 struct sockaddr_storage address={0};socklen_t size=sizeof(address);
 if(getpeername(3,(struct sockaddr *)&address,&size))return 0;
 if(socket_pin.family==AF_INET){struct sockaddr_in *v=(struct sockaddr_in *)&address;
  if(ntohs(v->sin_port)!=take(raw+40,4)||memcmp(&v->sin_addr,raw+64,4))return 0;
 }else {struct sockaddr_in6 *v=(struct sockaddr_in6 *)&address;
  if(ntohs(v->sin6_port)!=take(raw+40,4)||memcmp(&v->sin6_addr,raw+64,16))return 0;
 }
 return stamp(&now)&&now>=start&&now<end;
}
int imortal_admission_read_capsule_once_v1(const struct imortal_admission_capsule_pin_v1 *input,imortal_admission_handoff_current_v1 current,void *context,struct imortal_admission_capsule_v1 *output){
 if(atomic_exchange_explicit(&read_attempted,1,memory_order_relaxed)||!input||!output)return 0;
 uintptr_t a=(uintptr_t)input,b=(uintptr_t)output;
 if(a>UINTPTR_MAX-sizeof(*input)||b>UINTPTR_MAX-sizeof(*output)||(a<b+sizeof(*output)&&b<a+sizeof(*input)))return 0;
 const struct imortal_admission_capsule_pin_v1 pin=*input;memset(output,0,sizeof(*output));
 if(!current||!read_state(&pin)||current(pin.expected,context)!=1||!read_state(&pin)||
  current(pin.expected,context)!=1||!read_state(&pin))return 0;
 *output=pin.expected;return 1;
}
