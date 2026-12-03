#define _GNU_SOURCE
#include "receiver_projection_bootstrap.h"
#include "runtime_guard.h"
#include <openssl/sha.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
static unsigned attempted;
int imortal_receiver_projection_packet(const struct imortal_receiver_result_claim *claim,const uint8_t *projection,size_t size,uint8_t out[1336]){
 if(!out)return 0;
 memset(out,0,1336);uint8_t encoded[352],hash[32];
 if(!projection||size!=1296||!imortal_receiver_principal_claim(claim,encoded)||!SHA256(encoded,sizeof(encoded),hash))return 0;
 memcpy(out,"IMPB0001",8);memcpy(out+8,hash,32);memcpy(out+40,projection,1296);return 1;
}
static int channel(const struct imortal_receiver_result_channel *p){
 const int fds[]={3,4,5,6,7};int kind=0,pass=0,flags=fcntl(7,F_GETFD);struct stat st;struct ucred peer;struct sockaddr_un address={0};
 socklen_t n=sizeof(kind),m=sizeof(pass),k=sizeof(peer),a=sizeof(address);
 return p->version==1&&p->creator_pid>0&&p->actor_pid>0&&p->actor_pid!=getpid()&&
  p->creator_uid&&p->creator_gid&&p->actor_uid&&p->actor_gid&&flags>=0&&(flags&FD_CLOEXEC)&&
  !imortal_runtime_guard_null_standard_streams()&&!imortal_runtime_guard_inherited_descriptors(fds,5)&&
  !fstat(7,&st)&&S_ISSOCK(st.st_mode)&&(uint64_t)st.st_dev==p->device&&(uint64_t)st.st_ino==p->inode&&
  !getsockopt(7,SOL_SOCKET,SO_TYPE,&kind,&n)&&n==sizeof(kind)&&kind==SOCK_SEQPACKET&&
  !getsockopt(7,SOL_SOCKET,SO_PASSCRED,&pass,&m)&&m==sizeof(pass)&&pass==1&&
  !getsockname(7,(struct sockaddr *)&address,&a)&&address.sun_family==AF_UNIX&&
  !getsockopt(7,SOL_SOCKET,SO_PEERCRED,&peer,&k)&&k==sizeof(peer)&&peer.pid==p->creator_pid&&peer.uid==p->creator_uid&&peer.gid==p->creator_gid;
}
static int fresh(const struct timespec *started){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<started->tv_sec||
  (now.tv_sec==started->tv_sec&&now.tv_nsec<started->tv_nsec))return 0;
 time_t seconds=now.tv_sec-started->tv_sec;return seconds<15||(seconds==15&&now.tv_nsec<started->tv_nsec);
}
int imortal_receiver_projection_start(const struct imortal_receiver_result_channel *bootstrap,
 const struct imortal_receiver_result_channel *result,const struct imortal_receiver_result_channel *control,
 const struct imortal_receiver_result_claim *input,const struct imortal_provider_authority authorities[2],
 const struct imortal_registry_profile *root,const struct imortal_receiver_lease_ports *ports,
 const struct imortal_receiver_principal_mapper *mapper,imortal_projection_bootstrap_current current,void *context){
 if(attempted||imortal_runtime_guard_owner()==0)return 0;
 attempted=1;int valid=0;
 if(!bootstrap||!result||!control||!input||!authorities||!root||!ports||!mapper||!current){close(7);return 0;}
 const struct imortal_receiver_result_channel b=*bootstrap,r=*result,c=*control;
 const struct imortal_receiver_result_claim claim=*input;const struct imortal_provider_authority a[2]={authorities[0],authorities[1]};
 const struct imortal_registry_profile profile=*root;const struct imortal_receiver_lease_ports lease=*ports;
 struct imortal_receiver_principal_mapper projection=*mapper;struct timespec started;
 uint8_t packet[1336]={0},expected[1336];
 if(clock_gettime(CLOCK_MONOTONIC,&started)||memcmp(b.binding,claim.channel_binding,32)||!channel(&b)||
  current(b,claim,context)!=1||!fresh(&started)||!channel(&b))goto done;
 struct iovec io={packet,sizeof(packet)};union {struct cmsghdr align;uint8_t bytes[256];} ancillary={0};
 struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};
 ssize_t count=recvmsg(7,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);unsigned credentials=0,bad=0;
 if(count>=0)for(struct cmsghdr *h=CMSG_FIRSTHDR(&message);h;h=CMSG_NXTHDR(&message,h)){
  if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_RIGHTS&&h->cmsg_len>=CMSG_LEN(0)){
   size_t rights=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);for(size_t i=0;i<rights;i++){int fd;memcpy(&fd,(uint8_t *)CMSG_DATA(h)+i*sizeof(int),sizeof(fd));close(fd);}bad=1;
  }else if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS&&h->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
   struct ucred writer;memcpy(&writer,CMSG_DATA(h),sizeof(writer));credentials++;
   if(writer.pid!=b.actor_pid||writer.uid!=b.actor_uid||writer.gid!=b.actor_gid)bad=1;
  }else bad=1;
 }
 if(count!=1336||bad||credentials!=1||(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||!channel(&b)||!fresh(&started)||
  !imortal_receiver_projection_packet(&claim,packet+40,1296,expected)||memcmp(expected,packet,sizeof(packet)))goto done;
 uint8_t extra;ssize_t queued=recv(7,&extra,1,MSG_PEEK|MSG_DONTWAIT);
 if(queued>0||(queued<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK)||current(b,claim,context)!=1||!fresh(&started)||!channel(&b))goto done;
 memcpy(projection.projection,packet+40,1296);valid=1;
done:
 if(close(7)||!valid)return 0;
 if(imortal_runtime_guard_init()||!fresh(&started))return 0;
 return imortal_receiver_principal_control_begin(&r,&c,&claim,a,&profile,&lease,&projection);
}
