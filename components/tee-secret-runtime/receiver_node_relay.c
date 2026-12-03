#define _GNU_SOURCE
#include "receiver_node_relay.h"
#include "runtime_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
struct relay {
 unsigned phase,busy,steps,sequence,opcode,received,sent,client_closed,retirement,observed;
 uint64_t expiry_ms,last_clock;
 struct timespec started,last;
 struct imortal_receiver_result_channel node,server;
 struct imortal_receiver_result_claim claim;
 struct imortal_receiver_node_relay_ports ports;
 uint8_t request[96],reply[1112];
};
static struct relay *owned;static unsigned attempted;
static int deny(struct relay *p){if(p){p->phase=5;memset(p->request,0,sizeof(p->request));memset(p->reply,0,sizeof(p->reply));}return -1;}
static int budget(struct relay *p){
 struct timespec now;if(imortal_runtime_guard_check()||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->last.tv_sec||
  (now.tv_sec==p->last.tv_sec&&now.tv_nsec<p->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;if(seconds>15||(seconds==15&&now.tv_nsec>=p->started.tv_nsec))return 0;
 p->last=now;return 1;
}
static int channel(struct relay *p){
 const int fds[]={3,4,5,6};int flags=fcntl(4,F_GETFD),mode=fcntl(4,F_GETFL),type=0,pass=0;
 socklen_t size=sizeof(type),length=sizeof(struct ucred),address_size=sizeof(struct sockaddr_un),pass_size=sizeof(pass);
 struct stat st;struct ucred creator;struct sockaddr_un address={0};
 return budget(p)&&!imortal_runtime_guard_null_standard_streams()&&!imortal_runtime_guard_inherited_descriptors(fds,4)&&
  flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDWR&&!fstat(4,&st)&&S_ISSOCK(st.st_mode)&&
  (uint64_t)st.st_dev==p->node.device&&(uint64_t)st.st_ino==p->node.inode&&
  !getsockopt(4,SOL_SOCKET,SO_TYPE,&type,&size)&&size==sizeof(type)&&type==SOCK_STREAM&&
  !getsockname(4,(struct sockaddr *)&address,&address_size)&&address.sun_family==AF_UNIX&&
  !getsockopt(4,SOL_SOCKET,SO_PEERCRED,&creator,&length)&&length==sizeof(creator)&&
  creator.pid==p->node.creator_pid&&creator.uid==p->node.creator_uid&&creator.gid==p->node.creator_gid&&
  !getsockopt(4,SOL_SOCKET,SO_PASSCRED,&pass,&pass_size)&&pass_size==sizeof(pass)&&pass==1&&budget(p);
}
static int current(struct relay *p){return channel(p)&&p->ports.node_current(p->node,p->claim,p->ports.context)==1&&channel(p)&&p->ports.server_current(p->server,p->claim,p->ports.context)==1&&channel(p);}
static int clock_now(struct relay *p,uint64_t *now){
 if(!current(p)||p->ports.clock(now,p->ports.context)!=1||!current(p)||*now>9007199254740ULL||*now<p->claim.started_at||*now<p->claim.message.started_at||
  *now-p->claim.started_at>=15||*now-p->claim.message.started_at>=15||(p->observed&&*now<p->last_clock))return 0;
 p->observed=1;p->last_clock=*now;return 1;
}
static int idle(struct relay *p){uint8_t byte;errno=0;ssize_t n=recv(4,&byte,1,MSG_PEEK|MSG_DONTWAIT);return n<0&&(errno==EAGAIN||errno==EWOULDBLOCK)&&current(p);}
int imortal_receiver_node_relay_begin(const struct imortal_receiver_result_channel *server,const struct imortal_receiver_result_channel *node,
 const struct imortal_receiver_result_claim *claim,const struct imortal_receiver_node_relay_ports *ports){
 if(attempted||imortal_runtime_guard_check())return 0;
 attempted=1;if(!server||!node||!claim||!ports||!ports->clock||!ports->server_current||!ports->node_current)return 0;
 struct relay *p=imortal_guarded_alloc(sizeof(*p));if(!p)return 0;
 memset(p,0,sizeof(*p));p->server=*server;p->node=*node;p->claim=*claim;p->ports=*ports;
 if(clock_gettime(CLOCK_MONOTONIC,&p->started))goto failed;
 p->last=p->started;uint64_t now=0;
 if(node->version!=1||node->creator_pid<=0||node->actor_pid<=0||node->actor_pid==getpid()||!node->creator_uid||!node->creator_gid||!node->actor_uid||!node->actor_gid||
  memcmp(node->binding,claim->channel_binding,32)||!clock_now(p,&now)||!imortal_receiver_control_client_begin(server,claim,ports->clock,ports->server_current,ports->context))goto failed;
 p->phase=1;owned=p;return 1;
failed:(void)imortal_guarded_free(p,sizeof(*p));return 0;
}
static int step(struct relay *p){
 if(p->phase==4||p->phase==5)return -1;
 uint64_t now=0;if(p->steps++>=8192||!clock_now(p,&now))return deny(p);
 if(p->phase==2){
  if(!idle(p))return deny(p);
  struct imortal_receiver_control_reply reply;int n=imortal_receiver_control_client_poll(&reply);
  if(n<0)return deny(p);
  if(!n)return 0;
  if(reply.opcode!=p->opcode||reply.sequence!=p->sequence||!current(p)||
   !imortal_receiver_control_encode(reply.opcode,reply.sequence,reply.expires_ms,&p->claim,reply.opcode==3?&reply.principal:NULL,p->reply))return deny(p);
  p->retirement=n==2;p->expiry_ms=reply.expires_ms;p->sent=0;
  if(p->retirement){if(!imortal_receiver_control_client_close())return deny(p);p->client_closed=1;}
  p->phase=3;return 0;
 }
 if(p->phase==3){
  if(!idle(p)||(!p->retirement&&now*1000>=p->expiry_ms))return deny(p);
  size_t remaining=sizeof(p->reply)-p->sent;ssize_t n=send(4,p->reply+p->sent,remaining,MSG_DONTWAIT|MSG_NOSIGNAL);
  if(n<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&current(p))return 0;return deny(p);}
  if(n<=0||(size_t)n>remaining||!current(p))return deny(p);
  p->sent+=(unsigned)n;if(p->sent<sizeof(p->reply))return 0;
  memset(p->reply,0,sizeof(p->reply));
  if(p->retirement){p->phase=4;return 2;}
  if(!clock_now(p,&now)||now*1000>=p->expiry_ms)return deny(p);
  p->phase=1;return 1;
 }
 struct iovec io={p->request+p->received,sizeof(p->request)-p->received};
 union {struct cmsghdr align;uint8_t data[256];} control={0};struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.data,.msg_controllen=sizeof(control.data)};
 ssize_t n=recvmsg(4,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(n<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&current(p))return 0;return deny(p);}
 unsigned credentials=0;int bad=0;
 for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
  if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len>=CMSG_LEN(0)){
   size_t count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);for(size_t i=0;i<count;i++){int fd;memcpy(&fd,(uint8_t *)CMSG_DATA(c)+i*sizeof(int),sizeof(fd));close(fd);}bad=1;
  }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
   struct ucred actor;memcpy(&actor,CMSG_DATA(c),sizeof(actor));credentials++;
   if(actor.pid!=p->node.actor_pid||actor.uid!=p->node.actor_uid||actor.gid!=p->node.actor_gid)bad=1;
  }else bad=1;
 }
 if(n<=0||(size_t)n>io.iov_len||bad||credentials!=1||m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||!current(p))return deny(p);
 p->received+=(unsigned)n;if(p->received<sizeof(p->request))return 0;
 unsigned op=0,seq=0;
 if(!imortal_receiver_control_decode(p->request,sizeof(p->request),&p->claim,&op,&seq)||seq!=p->sequence+1||!idle(p)||!imortal_receiver_control_client_request(op))return deny(p);
 p->opcode=op;p->sequence=seq;p->received=0;memset(p->request,0,sizeof(p->request));p->phase=2;return 0;
}
int imortal_receiver_node_relay_step(void){
 if(imortal_runtime_guard_owner()||!owned||owned->busy)return -1;
 owned->busy=1;int result=step(owned);owned->busy=0;return result;
}
int imortal_receiver_node_relay_close(void){
 if(imortal_runtime_guard_owner()||!owned||owned->busy)return 0;
 if(!owned->client_closed&&!imortal_receiver_control_client_close())return 0;
 deny(owned);if(imortal_guarded_free(owned,sizeof(*owned)))return 0;
 owned=NULL;return 1;
}
