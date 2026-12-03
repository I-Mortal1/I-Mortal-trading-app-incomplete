#define _GNU_SOURCE
#include "receiver_control_client.h"
#include "runtime_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
struct client {
 unsigned phase,busy,sequence,opcode,steps,admitted,has_principal,observed;
 uint64_t expires_ms,last_clock;
 struct timespec started,last;
 struct imortal_receiver_result_channel profile;
 struct imortal_receiver_result_claim claim;
 struct imortal_receiver_principal principal;
 imortal_provider_clock clock;imortal_receiver_control_peer_current current;void *context;
 uint8_t request[96];
};
static struct client *owned;static unsigned attempted;
static int nonzero(const uint8_t *p,unsigned n){unsigned v=0;for(unsigned i=0;i<n;i++)v|=p[i];return v!=0;}
static int deny(struct client *p){if(p){p->phase=5;memset(p->request,0,sizeof(p->request));}return 0;}
static int budget(struct client *p){
 struct timespec now;if(imortal_runtime_guard_check()||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->last.tv_sec||
  (now.tv_sec==p->last.tv_sec&&now.tv_nsec<p->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;if(seconds>15||(seconds==15&&now.tv_nsec>=p->started.tv_nsec))return 0;
 p->last=now;return 1;
}
static int channel(struct client *p){
 const int fds[]={3,4,5,6};int flags=fcntl(3,F_GETFD),mode=fcntl(3,F_GETFL),type=0,pass=0;
 socklen_t length=sizeof(struct ucred),size=sizeof(type),pass_size=sizeof(pass),address_size=sizeof(struct sockaddr_un);
 struct stat st;struct ucred creator;struct sockaddr_un address={0};
 return budget(p)&&!imortal_runtime_guard_null_standard_streams()&&!imortal_runtime_guard_inherited_descriptors(fds,4)&&
  flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDWR&&!fstat(3,&st)&&S_ISSOCK(st.st_mode)&&
  (uint64_t)st.st_dev==p->profile.device&&(uint64_t)st.st_ino==p->profile.inode&&
  !getsockopt(3,SOL_SOCKET,SO_TYPE,&type,&size)&&size==sizeof(type)&&type==SOCK_SEQPACKET&&
  !getsockname(3,(struct sockaddr *)&address,&address_size)&&address.sun_family==AF_UNIX&&
  !getsockopt(3,SOL_SOCKET,SO_PEERCRED,&creator,&length)&&length==sizeof(creator)&&
  creator.pid==p->profile.creator_pid&&creator.uid==p->profile.creator_uid&&creator.gid==p->profile.creator_gid&&
  !getsockopt(3,SOL_SOCKET,SO_PASSCRED,&pass,&pass_size)&&pass_size==sizeof(pass)&&pass==1&&budget(p);
}
static int live(struct client *p){return channel(p)&&p->current(p->profile,p->claim,p->context)==1&&channel(p);}
static int clock_now(struct client *p,uint64_t *now){
 if(!live(p)||p->clock(now,p->context)!=1||!live(p)||*now>9007199254740ULL||*now<p->claim.started_at||*now<p->claim.message.started_at||
  *now-p->claim.started_at>=15||*now-p->claim.message.started_at>=15||(p->observed&&*now<p->last_clock))return 0;
 p->observed=1;p->last_clock=*now;return 1;
}
static int idle(struct client *p){uint8_t byte;errno=0;ssize_t n=recv(3,&byte,1,MSG_PEEK|MSG_DONTWAIT);return n<0&&(errno==EAGAIN||errno==EWOULDBLOCK)&&live(p);}
static void put(uint8_t *p,unsigned value){for(unsigned i=0;i<4;i++)p[3-i]=(uint8_t)(value>>(8*i));}
int imortal_receiver_control_client_begin(const struct imortal_receiver_result_channel *profile,const struct imortal_receiver_result_claim *claim,
 imortal_provider_clock clock,imortal_receiver_control_peer_current current,void *context){
 if(attempted||imortal_runtime_guard_check())return 0;
 attempted=1;if(!profile||!claim||!clock||!current)return 0;
 struct client *p=imortal_guarded_alloc(sizeof(*p));if(!p)return 0;
 memset(p,0,sizeof(*p));p->profile=*profile;p->claim=*claim;p->clock=clock;p->current=current;p->context=context;
 if(clock_gettime(CLOCK_MONOTONIC,&p->started))goto failed;
 p->last=p->started;uint64_t now=0;struct imortal_provider_request requests[2];
 if(profile->version!=1||profile->creator_pid<=0||profile->actor_pid<=0||profile->actor_pid==getpid()||!profile->creator_uid||!profile->creator_gid||
  !profile->actor_uid||!profile->actor_gid||!nonzero(claim->channel_binding,32)||!nonzero(claim->parent_nonce,32)||
  !memcmp(claim->parent_nonce,claim->message.nonce,32)||!imortal_receiver_message_requests(&p->claim.message,requests)||
  memcmp(profile->binding,claim->channel_binding,32)||!idle(p)||!clock_now(p,&now))goto failed;
 p->phase=1;owned=p;return 1;
failed:(void)imortal_guarded_free(p,sizeof(*p));return 0;
}
int imortal_receiver_control_client_request(unsigned opcode){
 if(imortal_runtime_guard_owner()||!owned||owned->busy)return 0;
 struct client *p=owned;
 if(p->phase!=1)return deny(p);
 p->busy=1;uint64_t now=0;int result=0;
 if(opcode<1||opcode>4||(opcode==1?p->admitted:opcode!=4&&!p->admitted)||p->sequence>=256||(opcode!=4&&p->sequence>=255)||
  !idle(p)||!clock_now(p,&now)||(opcode!=4&&p->expires_ms&&now*1000>=p->expires_ms))goto done;
 p->sequence++;p->opcode=opcode;memcpy(p->request,"IMLC0001",8);put(p->request+8,opcode);put(p->request+12,p->sequence);
 memcpy(p->request+16,p->claim.message.frame_sha256,32);memcpy(p->request+48,p->claim.message.request_id,16);memcpy(p->request+64,p->claim.channel_binding,32);
 p->phase=2;result=1;
done:if(!result)deny(p);p->busy=0;return result;
}
static int poll(struct client *p,struct imortal_receiver_control_reply *out){
 if(p->phase!=2&&p->phase!=3){deny(p);return -1;}
 uint64_t observed=0;
 if(p->steps++>=8192||!clock_now(p,&observed)||(p->opcode!=4&&p->expires_ms&&observed*1000>=p->expires_ms)){deny(p);return -1;}
 if(p->phase==2){
  uint64_t now=0;if(!idle(p)||!clock_now(p,&now)||(p->opcode!=4&&p->expires_ms&&now*1000>=p->expires_ms)){deny(p);return -1;}
  ssize_t n=send(3,p->request,sizeof(p->request),MSG_DONTWAIT|MSG_NOSIGNAL);
  if(n<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&live(p))return 0;deny(p);return -1;}
  if(n!=(ssize_t)sizeof(p->request)||!live(p)){deny(p);return -1;}
  memset(p->request,0,sizeof(p->request));p->phase=3;return 0;
 }
 uint8_t bytes[1112]={0};struct iovec io={bytes,sizeof(bytes)};
 union {struct cmsghdr align;uint8_t bytes[256];} control={0};
 struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t n=recvmsg(3,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(n<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&live(p))return 0;deny(p);return -1;}
 unsigned credentials=0;int bad=0;
 for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
  if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len>=CMSG_LEN(0)){
   size_t count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);for(size_t i=0;i<count;i++){int fd;memcpy(&fd,(uint8_t *)CMSG_DATA(c)+i*sizeof(int),sizeof(fd));close(fd);}bad=1;
  }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
   struct ucred actor;memcpy(&actor,CMSG_DATA(c),sizeof(actor));credentials++;
   if(actor.pid!=p->profile.actor_pid||actor.uid!=p->profile.actor_uid||actor.gid!=p->profile.actor_gid)bad=1;
  }else bad=1;
 }
 struct imortal_receiver_control_reply reply;uint64_t now=0;
 if(n!=1112||bad||credentials!=1||m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||!live(p)||
  !imortal_receiver_control_reply_decode(bytes,sizeof(bytes),&p->claim,p->opcode,p->sequence,&reply)||!clock_now(p,&now)){deny(p);return -1;}
 if(p->opcode==4){p->phase=4;*out=reply;return 2;}
 if(reply.expires_ms<=now*1000||p->claim.started_at>9007199254725ULL||reply.expires_ms>(p->claim.started_at+15)*1000||
  p->claim.message.started_at>9007199254725ULL||reply.expires_ms>(p->claim.message.started_at+15)*1000||
  (p->expires_ms&&reply.expires_ms>p->expires_ms)){deny(p);return -1;}
 if(p->opcode==3){if(p->has_principal&&memcmp(&p->principal,&reply.principal,sizeof(p->principal))){deny(p);return -1;}p->principal=reply.principal;p->has_principal=1;}
 p->expires_ms=reply.expires_ms;if(p->opcode==1)p->admitted=1;
 if(!idle(p)||!clock_now(p,&now)||now*1000>=p->expires_ms){deny(p);return -1;}
 p->phase=1;*out=reply;return 1;
}
int imortal_receiver_control_client_poll(struct imortal_receiver_control_reply *out){
 if(!out){if(!imortal_runtime_guard_owner()&&owned&&!owned->busy)deny(owned);return -1;}
 memset(out,0,sizeof(*out));if(imortal_runtime_guard_owner()||!owned||owned->busy)return -1;
 owned->busy=1;int result=poll(owned,out);owned->busy=0;return result;
}
int imortal_receiver_control_client_close(void){
 if(imortal_runtime_guard_owner()||!owned||owned->busy)return 0;
 deny(owned);if(imortal_guarded_free(owned,sizeof(*owned)))return 0;
 owned=NULL;return 1;
}
