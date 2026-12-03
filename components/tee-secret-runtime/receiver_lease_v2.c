#define _GNU_SOURCE
#include "receiver_lease_v2.h"
#include "control_authority_guarded.h"
#include "runtime_guard.h"
#include <fcntl.h>
#include <openssl/crypto.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
/* Separate V2 lease; legacy source and four-FD inventory are unchanged.
 * Public verification metadata plus opaque random capability only.
 * No signer, key export, filesystem selector or untrusted execution interface. */
struct lease {
 unsigned phase,adopted,observed,busy;
 uint64_t expires,last_clock;
 struct imortal_receiver_lease_v2_handle handle;
 struct imortal_receiver_result_ipc_v2 ipc;
 struct imortal_control_descriptor_v2 descriptors;
 struct imortal_registry_challenge adopted_challenge;
 struct imortal_receiver_lease_ports ports;
 struct timespec started,last;
};
static struct lease *owned;
static unsigned attempted;
static int retire(struct lease *p){if(p){p->phase=3;memset(p->ipc.core.packet,0,sizeof(p->ipc.core.packet));}return 0;}
static int same(const struct imortal_receiver_result_claim *a,const struct imortal_receiver_result_claim *b){
 const struct imortal_receiver_message *x=&a->message,*y=&b->message;
 return a->started_at==b->started_at&&!memcmp(a->parent_nonce,b->parent_nonce,32)&&!memcmp(a->channel_binding,b->channel_binding,32)&&
  x->started_at==y->started_at&&!memcmp(x->workload,y->workload,32)&&!memcmp(x->peer_digest,y->peer_digest,32)&&
  !memcmp(x->account,y->account,32)&&!memcmp(x->session,y->session,32)&&!memcmp(x->frame_sha256,y->frame_sha256,32)&&
  !memcmp(x->nonce,y->nonce,32)&&!memcmp(x->request_id,y->request_id,16)&&!memcmp(x->role_bindings,y->role_bindings,64);
}
static struct lease *lookup(const struct imortal_receiver_lease_v2_handle *handle){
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
 return budget(p)&&imortal_control_descriptor_v2_check(&p->descriptors)&&budget(p);
}
static int identity(struct lease *p){return channel(p)&&p->ports.identity(p->ipc.core.claim,p->ports.context)==1&&channel(p);}
static int read_clock(uint64_t *now,void *opaque){
 struct lease *p=opaque;
 if(!identity(p)||p->ports.clock(now,p->ports.context)!=1||!identity(p)||*now<p->ipc.core.claim.started_at||*now<p->ipc.core.claim.message.started_at||
  *now-p->ipc.core.claim.started_at>=15||*now-p->ipc.core.claim.message.started_at>=15||(p->observed&&*now<p->last_clock)||
  (p->adopted&&*now>=p->expires))return 0;
 p->last_clock=*now;p->observed=1;return 1;
}
static int identity_port(struct imortal_receiver_result_claim claim,void *opaque){struct lease *p=opaque;return same(&claim,&p->ipc.core.claim)&&identity(p);}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){
 struct lease *p=opaque;return identity(p)&&p->ports.current(a,m,p->ports.context)==1&&identity(p);
}
static int admitted_port(struct imortal_registry_profile root,void *opaque){
 struct lease *p=opaque;return identity(p)&&p->ports.admitted(root,p->ports.context)==1&&identity(p);
}
static int adopt_port(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,uint64_t expires,void *opaque){
 struct lease *p=opaque;
 if(p->adopted||!same(&claim,&p->ipc.core.claim)||!identity(p)||p->ports.adopt(claim,challenge,expires,p->ports.context)!=1)return 0;
 /* Record the verified minimum expiry only through the real verifier's adopt
  * callback. Later failure never refunds adoption or creates an active lease. */
 p->adopted=1;p->expires=expires;p->adopted_challenge=challenge;return identity(p);
}
static int live(struct lease *p){
 uint64_t now=0;if(!p->adopted||!p->expires||!read_clock(&now,p)||!admitted_port(p->ipc.core.root,p))return 0;
 for(unsigned i=0;i<2;i++)if(!current_port(p->ipc.core.authorities[i],p->ipc.core.claim.message,p)||!read_clock(&now,p))return 0;
 if(!identity(p)||p->ports.adoption_current(p->ipc.core.claim,p->adopted_challenge,p->expires,p->ports.context)!=1||!identity(p)||!read_clock(&now,p))return 0;
 /* Recheck revocation after the potentially slow durable adoption lookup. */
 if(!admitted_port(p->ipc.core.root,p))return 0;
 for(unsigned i=0;i<2;i++)if(!current_port(p->ipc.core.authorities[i],p->ipc.core.claim.message,p)||!read_clock(&now,p))return 0;
 return identity(p)&&read_clock(&now,p);
}
int imortal_receiver_lease_v2_start(struct imortal_receiver_lease_v2_handle *out,
 const struct imortal_control_descriptor_v2 *channel_profile,const struct imortal_receiver_result_claim *claim,
 const struct imortal_provider_authority authorities[2],const struct imortal_registry_profile *root,
 const struct imortal_receiver_lease_ports *ports){
 if(!out)return 0;
 if(attempted||!imortal_control_authority_guarded_metadata_ready()){memset(out,0,sizeof(*out));return 0;}
 attempted=1;
 if(!channel_profile||!claim||!authorities||!root||!ports||!ports->clock||!ports->current||!ports->admitted||!ports->identity||!ports->adopt||!ports->adoption_current){memset(out,0,sizeof(*out));return 0;}
 struct lease *p=imortal_guarded_alloc(sizeof(*p));
 if(!p){memset(out,0,sizeof(*out));return 0;}
 memset(p,0,sizeof(*p));p->ports=*ports;
 /* Copy before clearing caller output: even overlapping native input/output
  * cannot rewrite the enrolled context during this construction. */
 p->descriptors=*channel_profile;p->ipc.core.channel=channel_profile->existing[0];p->ipc.core.claim=*claim;p->ipc.core.authorities[0]=authorities[0];p->ipc.core.authorities[1]=authorities[1];p->ipc.core.root=*root;
 memset(out,0,sizeof(*out));
 unsigned nonzero=0;
 if(getrandom(p->handle.opaque,32,GRND_NONBLOCK)!=32||clock_gettime(CLOCK_MONOTONIC,&p->started))goto failed;
 for(unsigned i=0;i<32;i++)nonzero|=p->handle.opaque[i];
 if(!nonzero)goto failed;
 p->last=p->started;
 if(!imortal_receiver_result_ipc_v2_begin(&p->ipc,&p->descriptors,&p->ipc.core.claim,p->ipc.core.authorities,&p->ipc.core.root,
  read_clock,current_port,admitted_port,identity_port,adopt_port,p))goto failed;
 p->phase=1;owned=p;*out=p->handle;return 1;
failed:
 (void)imortal_guarded_free(p,sizeof(*p));return 0;
}
int imortal_receiver_lease_v2_step(const struct imortal_receiver_lease_v2_handle *handle){
 struct lease *p=lookup(handle);if(!p||p->busy)return -1;
 if(p->phase!=1){retire(p);return -1;}
 p->busy=1;
 if(!budget(p)){retire(p);p->busy=0;return -1;}
 int result=imortal_receiver_result_ipc_v2_step(&p->ipc);
 if(result<0){retire(p);p->busy=0;return -1;}if(!result){p->busy=0;return 0;}
 if(!live(p)){retire(p);p->busy=0;return -1;}
 p->phase=2;p->busy=0;return 1;
}
int imortal_receiver_lease_v2_check(const struct imortal_receiver_lease_v2_handle *handle,const struct imortal_receiver_result_claim *expected,uint64_t *expires){
 struct lease *p=lookup(handle);
 if(!expires)return p&&!p->busy?retire(p):0;
 *expires=0;
 if(!p||p->busy)return 0;
 p->busy=1;
 if(p->phase!=2||!expected||!same(expected,&p->ipc.core.claim)||!live(p)){retire(p);p->busy=0;return 0;}
 *expires=p->expires;p->busy=0;return 1;
}
int imortal_receiver_lease_v2_release(const struct imortal_receiver_lease_v2_handle *handle){struct lease *p=lookup(handle);if(!p||p->busy)return 0;retire(p);return 1;}
int imortal_receiver_lease_v2_destroy(const struct imortal_receiver_lease_v2_handle *handle){
 struct lease *p=lookup(handle);if(!p||p->busy)return 0;retire(p);
 if(imortal_guarded_free(p,sizeof(*p)))return 0;
 owned=NULL;return 1;
}
