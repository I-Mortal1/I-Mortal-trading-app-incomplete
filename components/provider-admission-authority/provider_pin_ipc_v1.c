#define _GNU_SOURCE
#include "provider_pin_ipc_v1.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <linux/capability.h>
#include <openssl/sha.h>
#include <poll.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static atomic_uint attempted;
static int disjoint(const void *a,size_t an,const void *b,size_t bn){uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;return a&&b&&x<=UINTPTR_MAX-an&&y<=UINTPTR_MAX-bn&&(x+an<=y||y+bn<=x);}
static uint64_t get(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|p[i];return v;}
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(v>>(8*i));}
static int nonzero(const uint8_t *p,unsigned n){unsigned seen=0;for(unsigned i=0;i<n;i++)seen|=p[i];return seen!=0;}
static int digest(const uint8_t request[248],uint8_t out[32]){
 static const uint8_t domain[]="I-MORTAL:PIN-BROKER-REQUEST:V1";
 uint8_t message[sizeof(domain)+248];memcpy(message,domain,sizeof(domain));memcpy(message+sizeof(domain),request,248);return SHA256(message,sizeof(message),out)!=NULL;
}
int imortal_provider_pin_reply_encode_v1(const uint8_t *request,size_t length,const struct imortal_admission_capsule_pin_v1 *approved,uint8_t out[80]){
 if(!disjoint(out,80,request,length)||!disjoint(out,80,approved,sizeof(*approved)))return 0;
 memset(out,0,80);if(length!=248||memcmp(request,"IMPPQ001",8)||!nonzero(request+8,32)||!approved->device||!approved->inode||
  get(request+40,8)!=approved->device||get(request+48,8)!=approved->inode||memcmp(request+56,approved->expected.bytes,192)||memcmp(request+56,"IMAH0001",8))return 0;
 memcpy(out,"IMPPR001",8);memcpy(out+8,request+8,32);if(!digest(request,out+40)){memset(out,0,80);return 0;}put(out+72,1,4);return 1;
}
/* I_Mortal guarded PUBLIC proof-to-response adapter. No transport authority. */
static atomic_uint approval_reply_attempted;
int imortal_provider_pin_approve_reply_once_v1(const uint8_t *input,size_t length,const struct imortal_provider_pin_profile_v1 *profile,const struct imortal_provider_request requests[2],const struct imortal_provider_receipt receipts[2],imortal_provider_clock clock,imortal_provider_current current,imortal_provider_consume consume,void *context,uint8_t out[80]){
 if(atomic_exchange_explicit(&approval_reply_attempted,1,memory_order_relaxed)||!disjoint(out,80,input,length)||!disjoint(out,80,profile,sizeof(*profile))||!disjoint(out,80,requests,2*sizeof(*requests))||!disjoint(out,80,receipts,2*sizeof(*receipts)))return 0;
 memset(out,0,80);
 if(length!=248||memcmp(input,"IMPPQ001",8)||!nonzero(input+8,32))return 0;
 uint8_t request[248];memcpy(request,input,248);
 struct imortal_admission_capsule_pin_v1 pin={.device=get(request+40,8),.inode=get(request+48,8)},approved={0};memcpy(pin.expected.bytes,request+56,192);
 if(!imortal_provider_pin_approval_once_v1(profile,&pin,requests,receipts,clock,current,consume,context,&approved)||!imortal_provider_pin_reply_encode_v1(request,248,&approved,out)){
  memset(out,0,80);return 0;
 }
 return 1;
}
static int remaining(const struct imortal_admission_capsule_pin_v1 *pin){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000||(uint64_t)t.tv_sec>(UINT64_MAX-999999999)/1000000000)return 0;
 uint64_t now=(uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec,start=get(pin->expected.bytes+112,8),end=get(pin->expected.bytes+120,8);
 if(now<start||now>=end||end-now>5000000000)return 0;
 return (int)((end-now+999999)/1000000);
}
static int mapped_state(const struct imortal_admission_capsule_pin_v1 *pin,size_t count){
 struct __user_cap_header_struct header={.version=_LINUX_CAPABILITY_VERSION_3};struct __user_cap_data_struct caps[2]={{0}};struct rlimit core;
 const int inventory[]={3,4,5};
 if(!getuid()||!getgid()||getuid()!=geteuid()||getgid()!=getegid()||syscall(SYS_gettid)!=getpid()||!imortal_runtime_guard_owner()||
  prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||prctl(PR_GET_DUMPABLE,0,0,0,0)!=0||getrlimit(RLIMIT_CORE,&core)||core.rlim_cur||core.rlim_max||
  syscall(SYS_capget,&header,caps)||caps[0].effective||caps[0].permitted||caps[0].inheritable||caps[1].effective||caps[1].permitted||caps[1].inheritable||
  imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,count)||!remaining(pin))return 0;
 struct stat socket_id,file_id;uint8_t raw[192];int file_flags=fcntl(4,F_GETFL);
 if(fstat(3,&socket_id)||!S_ISSOCK(socket_id.st_mode)||(uint64_t)socket_id.st_dev!=get(pin->expected.bytes+8,8)||socket_id.st_ino!=get(pin->expected.bytes+16,8)||
  fstat(4,&file_id)||!S_ISREG(file_id.st_mode)||(uint64_t)file_id.st_dev!=pin->device||file_id.st_ino!=pin->inode||file_id.st_size!=192||file_id.st_nlink||
  (file_id.st_mode&07777)!=0400||file_id.st_uid!=getuid()||file_id.st_gid!=getgid()||file_flags<0||(file_flags&O_ACCMODE)!=O_RDONLY||(file_flags&O_PATH)||
  fcntl(4,F_GETFD)!=FD_CLOEXEC||fcntl(4,F_GET_SEALS)!=15||pread(4,raw,192,0)!=192||memcmp(raw,pin->expected.bytes,192))return 0;
 return 1;
}
static int state(const struct imortal_admission_capsule_pin_v1 *pin,const struct imortal_provider_pin_channel_v1 *c){
 struct stat channel_id;int channel_flags=fcntl(5,F_GETFL);
 if(!mapped_state(pin,3)||fstat(5,&channel_id)||!S_ISSOCK(channel_id.st_mode)||(uint64_t)channel_id.st_dev!=c->device||channel_id.st_ino!=c->inode||
  channel_flags<0||(channel_flags&O_ACCMODE)!=O_RDWR||!(channel_flags&O_NONBLOCK)||fcntl(5,F_GETFD)!=FD_CLOEXEC)return 0;
 int value=0;socklen_t n=sizeof(value);
 if(getsockopt(5,SOL_SOCKET,SO_TYPE,&value,&n)||n!=sizeof(value)||value!=SOCK_SEQPACKET)return 0;
 n=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_DOMAIN,&value,&n)||n!=sizeof(value)||value!=AF_UNIX)return 0;
 n=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_ACCEPTCONN,&value,&n)||n!=sizeof(value)||value)return 0;
 n=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_PASSCRED,&value,&n)||n!=sizeof(value)||value!=1)return 0;
 n=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_ERROR,&value,&n)||n!=sizeof(value)||value)return 0;
 uint64_t cookie=0;n=sizeof(cookie);if(getsockopt(5,SOL_SOCKET,SO_COOKIE,&cookie,&n)||n!=sizeof(cookie)||cookie!=c->cookie)return 0;
 struct ucred peer={0};n=sizeof(peer);if(getsockopt(5,SOL_SOCKET,SO_PEERCRED,&peer,&n)||n!=sizeof(peer)||peer.pid<=0||(uint32_t)peer.pid!=c->peer_pid||peer.uid!=c->peer_uid||peer.gid!=c->peer_gid)return 0;
 struct pollfd health={.fd=5,.events=POLLRDHUP};return poll(&health,1,0)>=0&&!(health.revents&(POLLERR|POLLHUP|POLLNVAL|POLLRDHUP));
}
static int wait_for(const struct imortal_admission_capsule_pin_v1 *pin,short events){
 int ms=remaining(pin);struct pollfd p={.fd=5,.events=(short)(events|POLLRDHUP)};
 return ms&&poll(&p,1,ms)==1&&p.revents==events&&remaining(pin);
}
int imortal_provider_pin_exchange_once_v1(const struct imortal_provider_pin_profile_v1 *input_profile,const struct imortal_admission_capsule_pin_v1 *input_pin,const struct imortal_provider_pin_channel_v1 *input_channel,imortal_provider_pin_channel_current_v1 current,void *context,struct imortal_admission_capsule_pin_v1 *out){
 if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)||!disjoint(out,sizeof(*out),input_profile,sizeof(*input_profile))||!disjoint(out,sizeof(*out),input_pin,sizeof(*input_pin))||!disjoint(out,sizeof(*out),input_channel,sizeof(*input_channel)))return 0;
 const struct imortal_provider_pin_profile_v1 profile=*input_profile;const struct imortal_admission_capsule_pin_v1 pin=*input_pin;const struct imortal_provider_pin_channel_v1 channel=*input_channel;
 memset(out,0,sizeof(*out));uint8_t channels[2][32],request[248]={0},expected[32],reply[80]={0};
 if(!current||!channel.device||!channel.inode||!channel.cookie||!channel.peer_pid||channel.peer_pid==(uint32_t)getpid()||!channel.peer_uid||!channel.peer_gid||!nonzero(channel.enrollment,32)||
  profile.receiver_pid!=(uint32_t)getpid()||profile.origin_uid!=getuid()||profile.origin_gid!=getgid()||!imortal_provider_pin_channels_v1(&profile,&pin,channels)||
  !state(&pin,&channel)||current(channel,pin,context)!=1||!state(&pin,&channel))goto denied;
 struct pollfd stale={.fd=5,.events=POLLIN};if(poll(&stale,1,0)!=0)goto denied;
 memcpy(request,"IMPPQ001",8);if(getrandom(request+8,32,GRND_NONBLOCK)!=32||!nonzero(request+8,32))goto denied;
 put(request+40,pin.device,8);put(request+48,pin.inode,8);memcpy(request+56,pin.expected.bytes,192);
 if(!digest(request,expected)||!wait_for(&pin,POLLOUT)||!state(&pin,&channel)||send(5,request,248,MSG_DONTWAIT|MSG_NOSIGNAL)!=248||
  !state(&pin,&channel)||current(channel,pin,context)!=1||!state(&pin,&channel)||!wait_for(&pin,POLLIN))goto denied;
 union {struct cmsghdr align;uint8_t bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(16*sizeof(int))];} control={0};
 struct iovec io={reply,sizeof(reply)};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t n=recvmsg(5,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);if(n<0)goto denied;
 unsigned credentials=0;int bad=0;
 for(struct cmsghdr *h=CMSG_FIRSTHDR(&message);h;h=CMSG_NXTHDR(&message,h)){
  if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS&&h->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
   struct ucred peer;memcpy(&peer,CMSG_DATA(h),sizeof(peer));credentials++;if(peer.pid<=0||(uint32_t)peer.pid!=channel.peer_pid||peer.uid!=channel.peer_uid||peer.gid!=channel.peer_gid)bad=1;
  }else if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_RIGHTS&&h->cmsg_len>=CMSG_LEN(0)){
   size_t count=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int *)CMSG_DATA(h);for(size_t i=0;i<count;i++)(void)close(fds[i]);bad=1;
  }else bad=1;
 }
 if(n!=80||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||credentials!=1||bad||memcmp(reply,"IMPPR001",8)||memcmp(reply+8,request+8,32)||
  memcmp(reply+40,expected,32)||get(reply+72,4)!=1||nonzero(reply+76,4)||!state(&pin,&channel)||current(channel,pin,context)!=1||!state(&pin,&channel))goto denied;
 *out=pin;return 1;
denied:memset(out,0,sizeof(*out));return 0;
}

/* I_Mortal guarded responder: no pre-guard host inventories are changed. */
static atomic_uint responder_attempted;
static int responder_state(const struct imortal_admission_capsule_pin_v1 *pin,const struct imortal_provider_pin_channel_v1 *c){
 const int inventory[]={5};struct stat id;int value=0;socklen_t size=sizeof(value);
 if(imortal_runtime_guard_check()||imortal_runtime_guard_null_standard_streams()||imortal_runtime_guard_inherited_descriptors(inventory,1)||!remaining(pin)||
  !getuid()||!getgid()||getuid()!=geteuid()||getgid()!=getegid()||fstat(5,&id)||!S_ISSOCK(id.st_mode)||(uint64_t)id.st_dev!=c->device||id.st_ino!=c->inode||fcntl(5,F_GETFD)!=FD_CLOEXEC)return 0;
 int flags=fcntl(5,F_GETFL);if(flags<0||(flags&O_ACCMODE)!=O_RDWR||!(flags&O_NONBLOCK))return 0;
 if(getsockopt(5,SOL_SOCKET,SO_TYPE,&value,&size)||size!=sizeof(value)||value!=SOCK_SEQPACKET)return 0;
 size=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_DOMAIN,&value,&size)||size!=sizeof(value)||value!=AF_UNIX)return 0;
 size=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_ACCEPTCONN,&value,&size)||size!=sizeof(value)||value)return 0;
 size=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_PASSCRED,&value,&size)||size!=sizeof(value)||value!=1)return 0;
 size=sizeof(value);if(getsockopt(5,SOL_SOCKET,SO_ERROR,&value,&size)||size!=sizeof(value)||value)return 0;
 uint64_t cookie=0;size=sizeof(cookie);if(getsockopt(5,SOL_SOCKET,SO_COOKIE,&cookie,&size)||size!=sizeof(cookie)||cookie!=c->cookie)return 0;
 struct ucred peer={0};size=sizeof(peer);return !getsockopt(5,SOL_SOCKET,SO_PEERCRED,&peer,&size)&&size==sizeof(peer)&&peer.pid>0&&(uint32_t)peer.pid==c->peer_pid&&peer.uid==c->peer_uid&&peer.gid==c->peer_gid;
}
int imortal_provider_pin_respond_once_v1(const struct imortal_provider_pin_profile_v1 *input_profile,const struct imortal_admission_capsule_pin_v1 *input_pin,const struct imortal_provider_pin_channel_v1 *input_channel,const struct imortal_provider_request input_requests[2],const struct imortal_provider_receipt input_receipts[2],imortal_provider_pin_channel_current_v1 channel_current,imortal_provider_clock clock,imortal_provider_current current,imortal_provider_consume consume,void *context){
 if(atomic_exchange_explicit(&responder_attempted,1,memory_order_relaxed)||!input_profile||!input_pin||!input_channel||!input_requests||!input_receipts||!channel_current||!clock||!current||!consume)return 0;
 const struct imortal_provider_pin_profile_v1 profile=*input_profile;const struct imortal_admission_capsule_pin_v1 pin=*input_pin;const struct imortal_provider_pin_channel_v1 channel=*input_channel;
 const struct imortal_provider_request requests[2]={input_requests[0],input_requests[1]};const struct imortal_provider_receipt receipts[2]={input_receipts[0],input_receipts[1]};uint8_t channels[2][32];
 if(!channel.device||!channel.inode||!channel.cookie||!channel.peer_pid||channel.peer_pid==(uint32_t)getpid()||!channel.peer_uid||!channel.peer_gid||!nonzero(channel.enrollment,32)||
  channel.peer_pid!=profile.receiver_pid||channel.peer_uid!=profile.origin_uid||channel.peer_gid!=profile.origin_gid||!imortal_provider_pin_channels_v1(&profile,&pin,channels)||
  !responder_state(&pin,&channel)||channel_current(channel,pin,context)!=1||!responder_state(&pin,&channel))return 0;
 uint8_t request[248]={0},reply[80]={0};union {struct cmsghdr align;uint8_t bytes[CMSG_SPACE(sizeof(struct ucred))+CMSG_SPACE(16*sizeof(int))];} control={0};
 struct iovec io={request,sizeof(request)};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t received=recvmsg(5,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);if(received<0)return 0;
 unsigned credentials=0;int bad=0;
 for(struct cmsghdr *h=CMSG_FIRSTHDR(&message);h;h=CMSG_NXTHDR(&message,h)){
  if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS&&h->cmsg_len==CMSG_LEN(sizeof(struct ucred))){struct ucred peer;memcpy(&peer,CMSG_DATA(h),sizeof(peer));credentials++;if(peer.pid<=0||(uint32_t)peer.pid!=channel.peer_pid||peer.uid!=channel.peer_uid||peer.gid!=channel.peer_gid)bad=1;}
  else if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_RIGHTS&&h->cmsg_len>=CMSG_LEN(0)){size_t count=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int *)CMSG_DATA(h);for(size_t i=0;i<count;i++)(void)close(fds[i]);bad=1;}
  else bad=1;
 }
 if(received!=248||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||credentials!=1||bad||memcmp(request,"IMPPQ001",8)||!nonzero(request+8,32)||
  get(request+40,8)!=pin.device||get(request+48,8)!=pin.inode||memcmp(request+56,pin.expected.bytes,192)||!responder_state(&pin,&channel)||
  channel_current(channel,pin,context)!=1||!responder_state(&pin,&channel)||
  !imortal_provider_pin_approve_reply_once_v1(request,248,&profile,requests,receipts,clock,current,consume,context,reply)||
  !responder_state(&pin,&channel)||channel_current(channel,pin,context)!=1||!responder_state(&pin,&channel))return 0;
 if(send(5,reply,80,MSG_DONTWAIT|MSG_NOSIGNAL)!=80||!responder_state(&pin,&channel)||channel_current(channel,pin,context)!=1||!responder_state(&pin,&channel))return 0;
 return 1;
}

/* I_Mortal native handoff owner, not a socket creator or enrollment service. */
static atomic_uint owned_exchange_attempted;
static int owned_socket(const struct imortal_provider_pin_channel_v1 *c){
 struct stat identity;uint64_t cookie=0;socklen_t size=sizeof(cookie);
 return c->device&&c->inode&&c->cookie&&!fstat(5,&identity)&&S_ISSOCK(identity.st_mode)&&(uint64_t)identity.st_dev==c->device&&identity.st_ino==c->inode&&
  !getsockopt(5,SOL_SOCKET,SO_COOKIE,&cookie,&size)&&size==sizeof(cookie)&&cookie==c->cookie;
}
int imortal_provider_pin_owned_exchange_once_v1(const struct imortal_provider_pin_profile_v1 *input_profile,const struct imortal_admission_capsule_pin_v1 *input_pin,const struct imortal_provider_pin_channel_v1 *input_channel,imortal_provider_pin_channel_current_v1 current,void *context,struct imortal_admission_capsule_pin_v1 *out){
 if(atomic_exchange_explicit(&owned_exchange_attempted,1,memory_order_relaxed)||!disjoint(out,sizeof(*out),input_profile,sizeof(*input_profile))||!disjoint(out,sizeof(*out),input_pin,sizeof(*input_pin))||!disjoint(out,sizeof(*out),input_channel,sizeof(*input_channel)))return 0;
 const struct imortal_provider_pin_profile_v1 profile=*input_profile;const struct imortal_admission_capsule_pin_v1 pin=*input_pin;const struct imortal_provider_pin_channel_v1 channel=*input_channel;
 memset(out,0,sizeof(*out));if(!owned_socket(&channel))return 0;
 struct imortal_admission_capsule_pin_v1 approved={0};int good=imortal_provider_pin_exchange_once_v1(&profile,&pin,&channel,current,context,&approved);memset(out,0,sizeof(*out));
 /* Never close a replacement handle. Once ownership is accepted, uncertain
  * identity/close is terminal; Linux close is deliberately never retried. */
 uint64_t all_signals=UINT64_MAX,previous_signals=0;
 /* The Linux kernel mask is 64 bits on supported x86_64/aarch64. Use the
  * kernel interface so libc-reserved realtime handlers are blocked too. */
 if(syscall(SYS_rt_sigprocmask,SIG_BLOCK,&all_signals,&previous_signals,sizeof(all_signals)))_exit(126);
 if(!owned_socket(&channel)||close(5))_exit(126);
 errno=0;if(fcntl(5,F_GETFD)!=-1||errno!=EBADF)_exit(126);
 if(syscall(SYS_rt_sigprocmask,SIG_SETMASK,&previous_signals,NULL,sizeof(previous_signals)))_exit(126);
 if(!good||!mapped_state(&pin,2))return 0;
 *out=approved;return 1;
}

/* I_Mortal native host-compatible scoped authorizer; no Python/FFI export. */
static atomic_uint scoped_authorizer_attempted;
int imortal_provider_pin_authorize_scoped_once_v1(struct imortal_admission_capsule_pin_v1 observed,void *input,struct imortal_admission_capsule_pin_v1 *out){
 if(atomic_exchange_explicit(&scoped_authorizer_attempted,1,memory_order_relaxed)||!disjoint(out,sizeof(*out),input,sizeof(struct imortal_provider_pin_authorizer_v1)))return 0;
 const struct imortal_provider_pin_authorizer_v1 config=*(const struct imortal_provider_pin_authorizer_v1 *)input;
 memset(out,0,sizeof(*out));uint8_t channels[2][32];
 if(!config.open_channel||!config.channel_current||config.profile.receiver_pid!=(uint32_t)getpid()||config.profile.origin_uid!=getuid()||config.profile.origin_gid!=getgid()||
  !imortal_provider_pin_channels_v1(&config.profile,&observed,channels)||!mapped_state(&observed,2))return 0;
 struct imortal_provider_pin_channel_v1 channel={0};int opened=config.open_channel(observed,config.context,&channel);memset(out,0,sizeof(*out));
 if(opened!=1){const int inventory[]={3,4};if(imortal_runtime_guard_inherited_descriptors(inventory,2))_exit(126);return 0;}
 struct imortal_admission_capsule_pin_v1 approved={0};int good=imortal_provider_pin_owned_exchange_once_v1(&config.profile,&observed,&channel,config.channel_current,config.context,&approved);memset(out,0,sizeof(*out));
 const int inventory[]={3,4};if(imortal_runtime_guard_inherited_descriptors(inventory,2))_exit(126);
 if(!good||!mapped_state(&observed,2))return 0;
 *out=approved;return 1;
}
