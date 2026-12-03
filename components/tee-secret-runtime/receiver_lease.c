#define _GNU_SOURCE
#include "receiver_lease.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <openssl/crypto.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
struct lease {
 unsigned phase,adopted,observed,busy;
 uint64_t expires,last_clock;
 struct imortal_receiver_lease_handle handle;
 struct imortal_receiver_result_ipc ipc;
 struct imortal_registry_challenge adopted_challenge;
 struct imortal_receiver_lease_ports ports;
 struct timespec started,last;
};
static struct lease *owned;
static unsigned attempted;
static int retire(struct lease *p){if(p){p->phase=3;memset(p->ipc.packet,0,sizeof(p->ipc.packet));}return 0;}
static int same(const struct imortal_receiver_result_claim *a,const struct imortal_receiver_result_claim *b){
 const struct imortal_receiver_message *x=&a->message,*y=&b->message;
 return a->started_at==b->started_at&&!memcmp(a->parent_nonce,b->parent_nonce,32)&&!memcmp(a->channel_binding,b->channel_binding,32)&&
  x->started_at==y->started_at&&!memcmp(x->workload,y->workload,32)&&!memcmp(x->peer_digest,y->peer_digest,32)&&
  !memcmp(x->account,y->account,32)&&!memcmp(x->session,y->session,32)&&!memcmp(x->frame_sha256,y->frame_sha256,32)&&
  !memcmp(x->nonce,y->nonce,32)&&!memcmp(x->request_id,y->request_id,16)&&!memcmp(x->role_bindings,y->role_bindings,64);
}
static struct lease *lookup(const struct imortal_receiver_lease_handle *handle){
 if(!handle||imortal_runtime_guard_owner()||!owned||CRYPTO_memcmp(handle->opaque,owned->handle.opaque,32))return NULL;
 return owned;
}
static int budget(struct lease *p){
 struct timespec now;if(imortal_runtime_guard_check()||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->last.tv_sec||
  (now.tv_sec==p->last.tv_sec&&now.tv_nsec<p->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;
 if(seconds>15||(seconds==15&&now.tv_nsec>=p->started.tv_nsec))return 0;
 p->last=now;return 1;
}
static int channel(struct lease *p){
 const int fds[]={3,4,5,6};int flags=fcntl(3,F_GETFD),mode=fcntl(3,F_GETFL),type=0,pass=0;
 socklen_t length=sizeof(struct ucred),size=sizeof(type),pass_size=sizeof(pass),address_size=sizeof(struct sockaddr_un);
 struct stat st;struct ucred creator;struct sockaddr_un address={0};const struct imortal_receiver_result_channel *c=&p->ipc.channel;
 return budget(p)&&!imortal_runtime_guard_null_standard_streams()&&!imortal_runtime_guard_inherited_descriptors(fds,4)&&
  flags>=0&&(flags&FD_CLOEXEC)&&mode>=0&&(mode&O_ACCMODE)==O_RDWR&&!fstat(3,&st)&&S_ISSOCK(st.st_mode)&&
  (uint64_t)st.st_dev==c->device&&(uint64_t)st.st_ino==c->inode&&
  !getsockopt(3,SOL_SOCKET,SO_TYPE,&type,&size)&&size==sizeof(type)&&type==SOCK_SEQPACKET&&
  !getsockname(3,(struct sockaddr *)&address,&address_size)&&address.sun_family==AF_UNIX&&
  !getsockopt(3,SOL_SOCKET,SO_PEERCRED,&creator,&length)&&length==sizeof(creator)&&
  creator.pid==c->creator_pid&&creator.uid==c->creator_uid&&creator.gid==c->creator_gid&&
  !getsockopt(3,SOL_SOCKET,SO_PASSCRED,&pass,&pass_size)&&pass_size==sizeof(pass)&&pass==1&&budget(p);
}
static int identity(struct lease *p){return channel(p)&&p->ports.identity(p->ipc.claim,p->ports.context)==1&&channel(p);}
static int read_clock(uint64_t *now,void *opaque){
 struct lease *p=opaque;
 if(!identity(p)||p->ports.clock(now,p->ports.context)!=1||!identity(p)||*now<p->ipc.claim.started_at||*now<p->ipc.claim.message.started_at||
  *now-p->ipc.claim.started_at>=15||*now-p->ipc.claim.message.started_at>=15||(p->observed&&*now<p->last_clock)||
  (p->adopted&&*now>=p->expires))return 0;
 p->last_clock=*now;p->observed=1;return 1;
}
static int identity_port(struct imortal_receiver_result_claim claim,void *opaque){struct lease *p=opaque;return same(&claim,&p->ipc.claim)&&identity(p);}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){
 struct lease *p=opaque;return identity(p)&&p->ports.current(a,m,p->ports.context)==1&&identity(p);
}
static int admitted_port(struct imortal_registry_profile root,void *opaque){
 struct lease *p=opaque;return identity(p)&&p->ports.admitted(root,p->ports.context)==1&&identity(p);
}
static int adopt_port(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,uint64_t expires,void *opaque){
 struct lease *p=opaque;
 if(p->adopted||!same(&claim,&p->ipc.claim)||!identity(p)||p->ports.adopt(claim,challenge,expires,p->ports.context)!=1)return 0;
 /* Record the verified minimum expiry only through the real verifier's adopt
  * callback. Later failure never refunds adoption or creates an active lease. */
 p->adopted=1;p->expires=expires;p->adopted_challenge=challenge;return identity(p);
}
static int live(struct lease *p){
 uint64_t now=0;if(!p->adopted||!p->expires||!read_clock(&now,p)||!admitted_port(p->ipc.root,p))return 0;
 for(unsigned i=0;i<2;i++)if(!current_port(p->ipc.authorities[i],p->ipc.claim.message,p)||!read_clock(&now,p))return 0;
 if(!identity(p)||p->ports.adoption_current(p->ipc.claim,p->adopted_challenge,p->expires,p->ports.context)!=1||!identity(p)||!read_clock(&now,p))return 0;
 /* Recheck revocation after the potentially slow durable adoption lookup. */
 if(!admitted_port(p->ipc.root,p))return 0;
 for(unsigned i=0;i<2;i++)if(!current_port(p->ipc.authorities[i],p->ipc.claim.message,p)||!read_clock(&now,p))return 0;
 return identity(p)&&read_clock(&now,p);
}
int imortal_receiver_lease_start(struct imortal_receiver_lease_handle *out,
 const struct imortal_receiver_result_channel *channel_profile,const struct imortal_receiver_result_claim *claim,
 const struct imortal_provider_authority authorities[2],const struct imortal_registry_profile *root,
 const struct imortal_receiver_lease_ports *ports){
 if(!out)return 0;
 if(attempted||imortal_runtime_guard_check()){memset(out,0,sizeof(*out));return 0;}
 attempted=1;
 if(!channel_profile||!claim||!authorities||!root||!ports||!ports->clock||!ports->current||!ports->admitted||!ports->identity||!ports->adopt||!ports->adoption_current){memset(out,0,sizeof(*out));return 0;}
 struct lease *p=imortal_guarded_alloc(sizeof(*p));
 if(!p){memset(out,0,sizeof(*out));return 0;}
 memset(p,0,sizeof(*p));p->ports=*ports;
 /* Copy before clearing caller output: even overlapping native input/output
  * cannot rewrite the enrolled context during this construction. */
 p->ipc.channel=*channel_profile;p->ipc.claim=*claim;p->ipc.authorities[0]=authorities[0];p->ipc.authorities[1]=authorities[1];p->ipc.root=*root;
 memset(out,0,sizeof(*out));
 unsigned nonzero=0;
 if(getrandom(p->handle.opaque,32,GRND_NONBLOCK)!=32||clock_gettime(CLOCK_MONOTONIC,&p->started))goto failed;
 for(unsigned i=0;i<32;i++)nonzero|=p->handle.opaque[i];
 if(!nonzero)goto failed;
 p->last=p->started;
 if(!imortal_receiver_result_ipc_begin(&p->ipc,&p->ipc.channel,&p->ipc.claim,p->ipc.authorities,&p->ipc.root,
  read_clock,current_port,admitted_port,identity_port,adopt_port,p))goto failed;
 p->phase=1;owned=p;*out=p->handle;return 1;
failed:
 (void)imortal_guarded_free(p,sizeof(*p));return 0;
}
int imortal_receiver_lease_step(const struct imortal_receiver_lease_handle *handle){
 struct lease *p=lookup(handle);if(!p||p->busy)return -1;
 if(p->phase!=1){retire(p);return -1;}
 p->busy=1;
 if(!budget(p)){retire(p);p->busy=0;return -1;}
 int result=imortal_receiver_result_ipc_step(&p->ipc);
 if(result<0){retire(p);p->busy=0;return -1;}if(!result){p->busy=0;return 0;}
 if(!live(p)){retire(p);p->busy=0;return -1;}
 p->phase=2;p->busy=0;return 1;
}
int imortal_receiver_lease_check(const struct imortal_receiver_lease_handle *handle,const struct imortal_receiver_result_claim *expected,uint64_t *expires){
 struct lease *p=lookup(handle);
 if(!expires)return p&&!p->busy?retire(p):0;
 *expires=0;
 if(!p||p->busy)return 0;
 p->busy=1;
 if(p->phase!=2||!expected||!same(expected,&p->ipc.claim)||!live(p)){retire(p);p->busy=0;return 0;}
 *expires=p->expires;p->busy=0;return 1;
}
int imortal_receiver_lease_release(const struct imortal_receiver_lease_handle *handle){struct lease *p=lookup(handle);if(!p||p->busy)return 0;retire(p);return 1;}
int imortal_receiver_lease_destroy(const struct imortal_receiver_lease_handle *handle){
 struct lease *p=lookup(handle);if(!p||p->busy)return 0;retire(p);
 if(imortal_guarded_free(p,sizeof(*p)))return 0;
 owned=NULL;return 1;
}
