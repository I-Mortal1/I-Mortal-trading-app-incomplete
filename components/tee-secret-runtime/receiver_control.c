#define _GNU_SOURCE
#include "receiver_control.h"
#include "runtime_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
struct control {
 unsigned phase,sequence,opcode,steps,admitted,released,busy,has_principal;
 struct timespec started,last;
 struct imortal_receiver_result_channel profile;
 struct imortal_receiver_result_claim claim;
 struct imortal_receiver_lease_handle lease;
 struct imortal_receiver_principal principal;
 imortal_receiver_principal_resolver resolve;void *context;
 uint8_t reply[1112];
};
static struct control *owned;static unsigned attempted;
static int release(struct control *p){
 if(p->released)return 1;
 if(!imortal_receiver_lease_release(&p->lease)||!imortal_receiver_lease_destroy(&p->lease))return 0;
 memset(&p->lease,0,sizeof(p->lease));p->released=1;return 1;
}
static int deny(struct control *p){if(p){p->phase=5;memset(p->reply,0,sizeof(p->reply));(void)release(p);}return -1;}
static int budget(struct control *p){
 struct timespec now;if(imortal_runtime_guard_check()||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->last.tv_sec||
  (now.tv_sec==p->last.tv_sec&&now.tv_nsec<p->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;if(seconds>15||(seconds==15&&now.tv_nsec>=p->started.tv_nsec))return 0;
 p->last=now;return 1;
}
static int channel(struct control *p){
 const int fds[]={3,4,5,6};int flags=fcntl(4,F_GETFD),mode=fcntl(4,F_GETFL),kind=0,pass=0;
 socklen_t size=sizeof(kind),length=sizeof(struct ucred),address_size=sizeof(struct sockaddr_un),pass_size=sizeof(pass);
 struct stat st;struct ucred creator;struct sockaddr_un address={0};
 return budget(p)&&!imortal_runtime_guard_null_standard_streams()&&!imortal_runtime_guard_inherited_descriptors(fds,4)&&
  flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDWR&&!fstat(4,&st)&&S_ISSOCK(st.st_mode)&&
  (uint64_t)st.st_dev==p->profile.device&&(uint64_t)st.st_ino==p->profile.inode&&
  !getsockopt(4,SOL_SOCKET,SO_TYPE,&kind,&size)&&size==sizeof(kind)&&kind==SOCK_SEQPACKET&&
  !getsockname(4,(struct sockaddr *)&address,&address_size)&&address.sun_family==AF_UNIX&&
  !getsockopt(4,SOL_SOCKET,SO_PEERCRED,&creator,&length)&&length==sizeof(creator)&&
  creator.pid==p->profile.creator_pid&&creator.uid==p->profile.creator_uid&&creator.gid==p->profile.creator_gid&&
  !getsockopt(4,SOL_SOCKET,SO_PASSCRED,&pass,&pass_size)&&pass_size==sizeof(pass)&&pass==1&&budget(p);
}
static int idle(struct control *p){uint8_t byte;errno=0;ssize_t n=recv(4,&byte,1,MSG_PEEK|MSG_DONTWAIT);return n<0&&(errno==EAGAIN||errno==EWOULDBLOCK)&&channel(p);}
static int live(struct control *p,uint64_t *expiry){return channel(p)&&imortal_receiver_lease_check(&p->lease,&p->claim,expiry)&&channel(p);}
static int prepare(struct control *p){
 uint64_t expiry=0;if(!live(p,&expiry)||expiry>9007199254740ULL)return 0;
 struct imortal_receiver_principal principal={0};
 if(p->opcode==3){
  if(p->resolve(p->claim,&principal,p->context)!=1||!live(p,&expiry))return 0;
  /* Compare canonical public encodings, not struct padding/trailing mapper data. */
  uint8_t first[1112],second[1112];
  if(!imortal_receiver_control_encode(3,p->sequence,expiry*1000,&p->claim,&principal,first))return 0;
  if(p->has_principal&&(!imortal_receiver_control_encode(3,p->sequence,expiry*1000,&p->claim,&p->principal,second)||memcmp(first,second,sizeof(first))))return 0;
  p->principal=principal;p->has_principal=1;
 }
 return imortal_receiver_control_encode(p->opcode,p->sequence,expiry*1000,&p->claim,p->opcode==3?&principal:NULL,p->reply);
}
int imortal_receiver_control_begin(const struct imortal_receiver_result_channel *result,const struct imortal_receiver_result_channel *profile,
 const struct imortal_receiver_result_claim *claim,const struct imortal_provider_authority authorities[2],const struct imortal_registry_profile *root,
 const struct imortal_receiver_lease_ports *ports,imortal_receiver_principal_resolver resolve,void *context){
 if(attempted||imortal_runtime_guard_check())return 0;
 attempted=1;
 if(!result||!profile||!claim||!authorities||!root||!ports||!resolve)return 0;
 struct control *p=imortal_guarded_alloc(sizeof(*p));if(!p)return 0;
 memset(p,0,sizeof(*p));p->profile=*profile;p->claim=*claim;p->resolve=resolve;p->context=context;
 if(clock_gettime(CLOCK_MONOTONIC,&p->started))goto failed;
 p->last=p->started;
 if(profile->version!=1||profile->creator_pid<=0||profile->actor_pid<=0||profile->actor_pid==getpid()||!profile->creator_uid||!profile->creator_gid||
  !profile->actor_uid||!profile->actor_gid||memcmp(profile->binding,claim->channel_binding,32)||!channel(p)||
  !imortal_receiver_lease_start(&p->lease,result,claim,authorities,root,ports))goto failed;
 p->phase=1;owned=p;return 1;
failed:
 (void)imortal_guarded_free(p,sizeof(*p));return 0;
}
static int step(struct control *p){
 if(p->phase==4||p->phase==5)return -1;
 if(p->steps++>=8192||!channel(p))return deny(p);
 if(p->phase==2){
  if(!idle(p))return deny(p);
  int verified=imortal_receiver_lease_step(&p->lease);
  if(verified<0)return deny(p);
  if(!verified)return 0;
  p->admitted=1;if(!prepare(p))return deny(p);p->phase=3;return 0;
 }
 if(p->phase==3){
  uint64_t expiry=0;
  if(!idle(p)||(!p->released&&!live(p,&expiry)))return deny(p);
  ssize_t n=send(4,p->reply,sizeof(p->reply),MSG_DONTWAIT|MSG_NOSIGNAL);
  if(n<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&channel(p))return 0;return deny(p);}
  if(n!=(ssize_t)sizeof(p->reply)||!channel(p))return deny(p);
  memset(p->reply,0,sizeof(p->reply));
  if(p->released){p->phase=4;return 2;}
  if(!live(p,&expiry))return deny(p);
  p->phase=1;return 1;
 }
 uint8_t bytes[96]={0};struct iovec io={bytes,sizeof(bytes)};
 union {struct cmsghdr align;uint8_t data[256];} ancillary={0};
 struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.data,.msg_controllen=sizeof(ancillary.data)};
 ssize_t n=recvmsg(4,&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(n<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&channel(p))return 0;return deny(p);}
 unsigned credentials=0;int bad=0;
 for(struct cmsghdr *c=CMSG_FIRSTHDR(&message);c;c=CMSG_NXTHDR(&message,c)){
  if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len>=CMSG_LEN(0)){
   size_t count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);for(size_t i=0;i<count;i++){int fd;memcpy(&fd,(uint8_t *)CMSG_DATA(c)+i*sizeof(int),sizeof(fd));close(fd);}bad=1;
  }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
   struct ucred actor;memcpy(&actor,CMSG_DATA(c),sizeof(actor));credentials++;
   if(actor.pid!=p->profile.actor_pid||actor.uid!=p->profile.actor_uid||actor.gid!=p->profile.actor_gid)bad=1;
  }else bad=1;
 }
 unsigned opcode=0,sequence=0;
 if(n!=96||bad||credentials!=1||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||!channel(p)||
  !imortal_receiver_control_decode(bytes,sizeof(bytes),&p->claim,&opcode,&sequence)||sequence!=p->sequence+1||
  (opcode==1?p->admitted:opcode!=4&&!p->admitted))return deny(p);
 p->opcode=opcode;p->sequence=sequence;
 if(opcode==4){if(!release(p)||!imortal_receiver_control_encode(4,sequence,0,&p->claim,NULL,p->reply))return deny(p);p->phase=3;return 0;}
 if(opcode==1){p->phase=2;return 0;}
 if(!prepare(p))return deny(p);
 p->phase=3;return 0;
}
int imortal_receiver_control_step(void){
 if(imortal_runtime_guard_owner()||!owned||owned->busy)return -1;
 owned->busy=1;int result=step(owned);owned->busy=0;return result;
}
int imortal_receiver_control_close(void){
 if(imortal_runtime_guard_owner()||!owned||owned->busy)return 0;
 if(!release(owned))return 0;
 owned->phase=5;
 if(imortal_guarded_free(owned,sizeof(*owned)))return 0;
 owned=NULL;return 1;
}
