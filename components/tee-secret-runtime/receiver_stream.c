#define _GNU_SOURCE
#include "receiver_stream.h"
#include "receiver_peer_idle.h"
#include "runtime_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
static int deny(struct imortal_receiver_stream *s){
 if(s){s->used=1;s->phase=3;s->received=0;memset(s->packet,0,sizeof(s->packet));}return -1;
}
static int budget(struct imortal_receiver_stream *s){
 struct timespec now;
 if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->last.tv_sec||(now.tv_sec==s->last.tv_sec&&now.tv_nsec<s->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-s->started.tv_sec;
 if(seconds>15||(seconds==15&&now.tv_nsec>=s->started.tv_nsec))return 0;
 s->last=now;return 1;
}
static int socket_info(struct imortal_receiver_stream *s,unsigned index,int capture){
 int fd=(int)index+5,flags=fcntl(fd,F_GETFD),mode=fcntl(fd,F_GETFL),type=0;
 struct stat st;struct ucred credentials;struct sockaddr_un address={0};
 socklen_t size=sizeof(type),length=sizeof(credentials),address_size=sizeof(address);
 if(flags<0||(flags&FD_CLOEXEC)||mode<0||(mode&O_ACCMODE)!=O_RDWR||fstat(fd,&st)||!S_ISSOCK(st.st_mode)||
  getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size)||size!=sizeof(type)||type!=SOCK_STREAM||
  getsockname(fd,(struct sockaddr *)&address,&address_size)||address.sun_family!=AF_UNIX||
  getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&credentials,&length)||length!=sizeof(credentials)||
  credentials.pid!=s->peers.peers[index].creator_pid||credentials.uid!=s->peers.peers[index].creator_uid||credentials.gid!=s->peers.peers[index].creator_gid)return 0;
 if(capture){s->device[index]=(uint64_t)st.st_dev;s->inode[index]=(uint64_t)st.st_ino;}
 else if(s->device[index]!=(uint64_t)st.st_dev||s->inode[index]!=(uint64_t)st.st_ino)return 0;
 return 1;
}
static int current(struct imortal_receiver_stream *s){
 const int inventory[]={3,4,5,6};int enabled=0;socklen_t length=sizeof(enabled);
 if(!budget(s)||imortal_runtime_guard_check()||imortal_runtime_guard_null_standard_streams()||
  imortal_runtime_guard_inherited_descriptors(inventory,4)||!socket_info(s,0,0)||!socket_info(s,1,0)||
  getsockopt(6,SOL_SOCKET,SO_PASSCRED,&enabled,&length)||length!=sizeof(enabled)||enabled!=1)return 0;
 unsigned char byte=0;errno=0;ssize_t count=recv(5,&byte,1,MSG_PEEK|MSG_DONTWAIT);
 return count<0&&(errno==EAGAIN||errno==EWOULDBLOCK)&&budget(s);
}
int imortal_receiver_stream_begin(struct imortal_receiver_stream *s,
 const struct imortal_receiver_peers *peers,const struct imortal_receiver_message *message){
 if(!s||s->used)return 0;
 s->used=1;s->phase=3;s->received=0;s->steps=0;memset(s->packet,0,sizeof(s->packet));
 if(!peers||!message||clock_gettime(CLOCK_MONOTONIC,&s->started)||imortal_runtime_guard_check())return 0;
 s->last=s->started;s->peers=*peers;s->message=*message;
 uint8_t digest[32];struct imortal_provider_request requests[2];
 if(!imortal_receiver_message_requests(&s->message,requests)||!imortal_receiver_peers_idle_check(&s->peers,digest)||
  memcmp(digest,s->message.peer_digest,32)||memcmp(s->message.workload,s->peers.workload,32))return 0;
 for(unsigned i=0;i<2;i++)if(memcmp(s->message.role_bindings[i],s->peers.peers[i].role_binding,32)||!socket_info(s,i,1))return 0;
 if(!current(s))return 0;
 s->phase=1;return 1;
}
int imortal_receiver_stream_step(struct imortal_receiver_stream *s,uint8_t out[IMORTAL_RECEIVER_BUNDLE_SIZE]){
 if(!out)return deny(s);
 if(s){uintptr_t a=(uintptr_t)out,b=(uintptr_t)s;
  if((a>=b&&a-b<sizeof(*s))||(b>=a&&b-a<IMORTAL_RECEIVER_BUNDLE_SIZE))return deny(s);
 }
 memset(out,0,IMORTAL_RECEIVER_BUNDLE_SIZE);
 if(!s)return -1;
 if(s->phase!=1){if(s->phase==2||s->phase==3)return -1;return deny(s);}
 if(s->received>=sizeof(s->packet)||s->steps>=1024||!current(s))return deny(s);
 s->steps++;
 struct iovec io={.iov_base=s->packet+s->received,.iov_len=sizeof(s->packet)-s->received};
 union {struct cmsghdr alignment;unsigned char bytes[256];} control={0};
 struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t count=recvmsg(6,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(count<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&current(s))return 0;return deny(s);}
 unsigned credentials=0;int bad=0;
 for(struct cmsghdr *item=CMSG_FIRSTHDR(&message);item;item=CMSG_NXTHDR(&message,item)){
  if(item->cmsg_level==SOL_SOCKET&&item->cmsg_type==SCM_RIGHTS&&item->cmsg_len>=CMSG_LEN(0)){
   size_t handles=(item->cmsg_len-CMSG_LEN(0))/sizeof(int);
   for(size_t i=0;i<handles;i++){int fd;memcpy(&fd,(unsigned char *)CMSG_DATA(item)+i*sizeof(int),sizeof(fd));close(fd);}bad=1;
  }else if(item->cmsg_level==SOL_SOCKET&&item->cmsg_type==SCM_CREDENTIALS&&item->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
   struct ucred sender;memcpy(&sender,CMSG_DATA(item),sizeof(sender));credentials++;
   if(sender.pid!=s->peers.peers[1].creator_pid||sender.uid!=s->peers.peers[1].creator_uid||sender.gid!=s->peers.peers[1].creator_gid)bad=1;
  }else bad=1;
 }
 if(count<=0||(size_t)count>io.iov_len||bad||credentials!=1||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||!current(s))return deny(s);
 s->received+=(unsigned)count;
 if(s->received<sizeof(s->packet))return 0;
 uint8_t digest[32];struct imortal_provider_receipt parsed[2];
 if(!imortal_receiver_bundle_decode(&s->message,s->packet,sizeof(s->packet),parsed)||
  !imortal_receiver_peers_idle_check(&s->peers,digest)||memcmp(digest,s->message.peer_digest,32)||!current(s))return deny(s);
 memcpy(out,s->packet,sizeof(s->packet));memset(s->packet,0,sizeof(s->packet));s->phase=2;return 1;
}
