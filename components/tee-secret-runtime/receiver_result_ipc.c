#define _GNU_SOURCE
#include "receiver_result_ipc.h"
#include "runtime_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
static int nonzero(const uint8_t p[32]){unsigned n=0;for(unsigned i=0;i<32;i++)n|=p[i];return n!=0;}
static int deny(struct imortal_receiver_result_ipc *s){if(s){s->used=1;s->phase=3;s->verified=0;s->attempt.verified=0;memset(s->packet,0,sizeof(s->packet));}return -1;}
static int budget(struct imortal_receiver_result_ipc *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->last.tv_sec||(now.tv_sec==s->last.tv_sec&&now.tv_nsec<s->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-s->started.tv_sec;if(seconds>15||(seconds==15&&now.tv_nsec>=s->started.tv_nsec))return 0;
 s->last=now;return !imortal_runtime_guard_check();
}
static int channel(struct imortal_receiver_result_ipc *s){
 const int inventory[]={3,4,5,6};int flags=fcntl(3,F_GETFD),mode=fcntl(3,F_GETFL),kind=0,pass=0;
 socklen_t size=sizeof(kind),length=sizeof(struct ucred),address_size=sizeof(struct sockaddr_un),pass_size=sizeof(pass);
 struct stat metadata;struct ucred creator;struct sockaddr_un address={0};
 return budget(s)&&!imortal_runtime_guard_null_standard_streams()&&!imortal_runtime_guard_inherited_descriptors(inventory,4)&&
  flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDWR&&!fstat(3,&metadata)&&S_ISSOCK(metadata.st_mode)&&
  (uint64_t)metadata.st_dev==s->channel.device&&(uint64_t)metadata.st_ino==s->channel.inode&&
  !getsockopt(3,SOL_SOCKET,SO_TYPE,&kind,&size)&&size==sizeof(kind)&&kind==SOCK_SEQPACKET&&
  !getsockname(3,(struct sockaddr *)&address,&address_size)&&address.sun_family==AF_UNIX&&
  !getsockopt(3,SOL_SOCKET,SO_PEERCRED,&creator,&length)&&length==sizeof(creator)&&
  creator.pid==s->channel.creator_pid&&creator.uid==s->channel.creator_uid&&creator.gid==s->channel.creator_gid&&
  !getsockopt(3,SOL_SOCKET,SO_PASSCRED,&pass,&pass_size)&&pass_size==sizeof(pass)&&pass==1&&budget(s);
}
static int identity_port(struct imortal_receiver_result_claim claim,void *opaque){struct imortal_receiver_result_ipc *s=opaque;return channel(s)&&s->identity(claim,s->context)==1&&channel(s);}
static int admitted_port(struct imortal_registry_profile profile,void *opaque){struct imortal_receiver_result_ipc *s=opaque;return channel(s)&&s->admitted(profile,s->context)==1&&channel(s);}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){struct imortal_receiver_result_ipc *s=opaque;return channel(s)&&s->current(a,m,s->context)==1&&channel(s);}
static int adopt_port(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,uint64_t expires,void *opaque){struct imortal_receiver_result_ipc *s=opaque;return channel(s)&&s->adopt(claim,challenge,expires,s->context)==1&&channel(s);}
static int clock_port(uint64_t *now,void *opaque){
 struct imortal_receiver_result_ipc *s=opaque;
 if(!channel(s)||s->clock(now,s->context)!=1||!channel(s)||*now<s->claim.started_at||*now<s->claim.message.started_at||
  *now-s->claim.started_at>=15||*now-s->claim.message.started_at>=15||(s->observed&&*now<s->last_authority))return 0;
 s->observed=1;s->last_authority=*now;return 1;
}
int imortal_receiver_result_ipc_begin(struct imortal_receiver_result_ipc *s,
 const struct imortal_receiver_result_channel *profile,const struct imortal_receiver_result_claim *claim,
 const struct imortal_provider_authority authorities[2],const struct imortal_registry_profile *root,
 imortal_provider_clock clock,imortal_receiver_message_current current,imortal_registry_admission admitted,
 imortal_receiver_result_identity identity,imortal_receiver_result_adopt adopt,void *context){
 if(!s||s->used)return 0;
 s->used=1;s->phase=3;s->verified=0;s->steps=0;s->observed=0;memset(s->packet,0,sizeof(s->packet));
 if(s->attempt.used||!profile||!claim||!authorities||!root||!clock||!current||!admitted||!identity||!adopt||imortal_runtime_guard_check())return 0;
 s->channel=*profile;s->claim=*claim;s->authorities[0]=authorities[0];s->authorities[1]=authorities[1];s->root=*root;
 s->clock=clock;s->current=current;s->admitted=admitted;s->identity=identity;s->adopt=adopt;s->context=context;
 if(profile->version!=1||profile->creator_pid<=0||profile->actor_pid<=0||profile->actor_pid==getpid()||
  !profile->creator_uid||!profile->creator_gid||!profile->actor_uid||!profile->actor_gid||!profile->inode||!nonzero(profile->binding)||memcmp(profile->binding,claim->channel_binding,32)||
  clock_gettime(CLOCK_MONOTONIC,&s->started))return 0;
 s->last=s->started;uint64_t now=0;
 if(!identity_port(s->claim,s)||!clock_port(&now,s)){deny(s);return 0;}
 s->phase=1;return 1;
}
int imortal_receiver_result_ipc_step(struct imortal_receiver_result_ipc *s){
 if(!s)return -1;
 if(s->phase==2||s->phase==3)return -1;
 if(!s->used||s->phase!=1||s->steps>=1024||!channel(s))return deny(s);
 s->steps++;
 struct iovec io={.iov_base=s->packet,.iov_len=sizeof(s->packet)};
 union {struct cmsghdr alignment;uint8_t bytes[256];} control={0};
 struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t count=recvmsg(3,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(count<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&channel(s))return 0;return deny(s);}
 unsigned credentials=0;int bad=0;
 for(struct cmsghdr *item=CMSG_FIRSTHDR(&message);item;item=CMSG_NXTHDR(&message,item)){
  if(item->cmsg_level==SOL_SOCKET&&item->cmsg_type==SCM_RIGHTS&&item->cmsg_len>=CMSG_LEN(0)){
   size_t handles=(item->cmsg_len-CMSG_LEN(0))/sizeof(int);
   for(size_t i=0;i<handles;i++){int fd;memcpy(&fd,(uint8_t *)CMSG_DATA(item)+i*sizeof(int),sizeof(fd));close(fd);}bad=1;
  }else if(item->cmsg_level==SOL_SOCKET&&item->cmsg_type==SCM_CREDENTIALS&&item->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
   struct ucred actor;memcpy(&actor,CMSG_DATA(item),sizeof(actor));credentials++;
   if(actor.pid!=s->channel.actor_pid||actor.uid!=s->channel.actor_uid||actor.gid!=s->channel.actor_gid)bad=1;
  }else bad=1;
 }
 if(count!=IMORTAL_RECEIVER_RESULT_SIZE||bad||credentials!=1||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||!channel(s))return deny(s);
 int verified=imortal_receiver_result_verify(&s->attempt,&s->claim,s->authorities,&s->root,s->packet,sizeof(s->packet),
  clock_port,current_port,admitted_port,identity_port,adopt_port,s);
 memset(s->packet,0,sizeof(s->packet));
 if(!verified||!channel(s))return deny(s);
 s->verified=1;s->phase=2;return 1;
}
