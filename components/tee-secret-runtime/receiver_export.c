#define _GNU_SOURCE
#include "receiver_export.h"
#include "receiver_exchange.h"
#include "receiver_peer_idle.h"
#include "runtime_guard.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
struct operation {
 struct imortal_receiver_result_channel destination;
 struct imortal_receiver_peers peers;
 struct imortal_receiver_result_claim claim;
 struct imortal_provider_authority authorities[2];
 struct imortal_registry_profile root;
 struct imortal_receiver_export_ports ports;
 struct timespec started,last;
 uint64_t last_clock;unsigned observed;
};
static int fresh(struct operation *p){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->last.tv_sec||
  (now.tv_sec==p->last.tv_sec&&now.tv_nsec<p->last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;
 if(seconds>15||(seconds==15&&now.tv_nsec>=p->started.tv_nsec))return 0;
 p->last=now;return !imortal_runtime_guard_check();
}
static int channel(struct operation *p){
 const int inventory[]={3,4,5,6};struct stat st;struct ucred creator;
 struct sockaddr_un address={0};socklen_t length=sizeof(creator),size=sizeof(address),type_size=sizeof(int);
 int flags=fcntl(3,F_GETFD),access=fcntl(3,F_GETFL),type=0;uint8_t digest[32];
 return fresh(p)&&!imortal_runtime_guard_null_standard_streams()&&
  !imortal_runtime_guard_inherited_descriptors(inventory,4)&&flags>=0&&(flags&FD_CLOEXEC)&&access>=0&&(access&O_ACCMODE)==O_RDWR&&
  !fstat(3,&st)&&S_ISSOCK(st.st_mode)&&(uint64_t)st.st_dev==p->destination.device&&(uint64_t)st.st_ino==p->destination.inode&&
  !getsockopt(3,SOL_SOCKET,SO_TYPE,&type,&type_size)&&type_size==sizeof(type)&&type==SOCK_SEQPACKET&&
  !getsockname(3,(struct sockaddr *)&address,&size)&&address.sun_family==AF_UNIX&&
  !getsockopt(3,SOL_SOCKET,SO_PEERCRED,&creator,&length)&&length==sizeof(creator)&&
  creator.pid==p->destination.creator_pid&&creator.uid==p->destination.creator_uid&&creator.gid==p->destination.creator_gid&&
  p->destination.actor_pid==getpid()&&p->destination.actor_uid==getuid()&&p->destination.actor_gid==getgid()&&
  imortal_receiver_peers_idle_check(&p->peers,digest)&&!memcmp(digest,p->claim.message.peer_digest,32)&&fresh(p);
}
static int identity(struct operation *p){
 return channel(p)&&p->ports.identity(p->peers,p->claim.message,p->ports.context)==1&&channel(p)&&
  p->ports.parent_identity(p->claim,p->ports.context)==1&&channel(p);
}
static int clock_port(uint64_t *now,void *opaque){
 struct operation *p=opaque;
 if(!identity(p)||p->ports.clock(now,p->ports.context)!=1||!identity(p)||*now<p->claim.started_at||
  *now<p->claim.message.started_at||*now-p->claim.started_at>=15||*now-p->claim.message.started_at>=15||
  (p->observed&&*now<p->last_clock))return 0;
 p->observed=1;p->last_clock=*now;return 1;
}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){
 struct operation *p=opaque;return identity(p)&&p->ports.current(a,m,p->ports.context)==1&&identity(p);
}
static int identity_port(struct imortal_receiver_peers peers,struct imortal_receiver_message m,void *opaque){
 (void)peers;(void)m;return identity(opaque);
}
static int consume_port(struct imortal_receiver_message m,uint64_t expires,void *opaque){
 struct operation *p=opaque;return identity(p)&&p->ports.consume(m,expires,p->ports.context)==1&&identity(p);
}
static int admitted_port(struct imortal_registry_profile root,void *opaque){
 struct operation *p=opaque;return identity(p)&&p->ports.admitted(root,p->ports.context)==1&&identity(p);
}
static int all_current(struct operation *p){
 uint64_t now=0;if(!clock_port(&now,p))return 0;
 for(unsigned i=0;i<2;i++)if(!current_port(p->authorities[i],p->claim.message,p))return 0;
 return admitted_port(p->root,p)&&identity(p)&&clock_port(&now,p);
}
int imortal_receiver_export_run(struct imortal_receiver_export *state,
 const struct imortal_receiver_result_channel *destination,const struct imortal_receiver_peers *peers,
 const struct imortal_receiver_result_claim *claim,const struct imortal_provider_authority authorities[2],
 const struct imortal_registry_profile *root,const uint8_t *bundle,size_t size,
 const struct imortal_receiver_export_ports *ports){
 if(!state||state->used)return 0;
 state->used=1;state->commit_attempted=0;state->committed=0;state->sent=0;
 if(!destination||!peers||!claim||!authorities||!root||!bundle||size!=264||!ports||
  !ports->clock||!ports->current||!ports->consume||!ports->identity||!ports->parent_identity||!ports->admitted||!ports->commit||imortal_runtime_guard_check())return 0;
 struct operation p={.destination=*destination,.peers=*peers,.claim=*claim,.authorities={authorities[0],authorities[1]},.root=*root,.ports=*ports};
 uint8_t copy[264],wire[IMORTAL_RECEIVER_RESULT_SIZE]={0};memcpy(copy,bundle,sizeof(copy));int sent=0;
 if(clock_gettime(CLOCK_MONOTONIC,&p.started))goto done;
 p.last=p.started;
 if(p.destination.version!=1||p.destination.creator_pid<=0||!p.destination.creator_uid||!p.destination.creator_gid||
  !p.destination.actor_uid||!p.destination.actor_gid||!p.destination.inode||memcmp(p.destination.binding,p.claim.channel_binding,32)||
  memcmp(p.peers.workload,p.claim.message.workload,32)||!all_current(&p))goto done;
 /* Canonical public encodings must identify three different keys. The receiver
  * additionally performs mathematical key comparison before any adoption. */
 uint8_t fingerprint[32];
 if(!p.root.public_key_length||p.root.public_key_length>128||!SHA256(p.root.public_key_der,p.root.public_key_length,fingerprint)||
  !memcmp(fingerprint,p.authorities[0].fingerprint,32)||!memcmp(fingerprint,p.authorities[1].fingerprint,32))goto done;
 struct imortal_registry_challenge challenge;
 if(!imortal_receiver_result_challenge(&p.claim,p.authorities,copy,sizeof(copy),&challenge))goto done;
 struct imortal_receiver_bundle_attempt attempt={0};
 if(!imortal_receiver_bundle_operation(&attempt,&p.peers,p.authorities,&p.claim.message,copy,sizeof(copy),
  clock_port,current_port,consume_port,identity_port,&p)||!all_current(&p))goto done;
 struct imortal_registry_receipt ack={0};
 state->commit_attempted=1;
 if(p.ports.commit(p.claim,challenge,copy,&ack,p.ports.context)!=1)goto done;
 state->committed=1;
 if(!all_current(&p)||!imortal_registry_verify(&p.root,&challenge,&ack,clock_port,admitted_port,&p)||
  !imortal_receiver_result_encode(&p.claim,p.authorities,copy,sizeof(copy),&ack,wire)||!all_current(&p))goto done;
 for(unsigned step=0;step<1024;step++){
  /* Recheck revocation AND exact ACK expiry on every attempted send, not merely
   * monotonic operation budget. No retransmission after any completed send. */
  uint64_t now=0;
  if(!all_current(&p)||!clock_port(&now,&p)||now>=ack.expires_at)goto done;
  ssize_t count=send(3,wire,sizeof(wire),MSG_DONTWAIT|MSG_NOSIGNAL);
  if(count==(ssize_t)sizeof(wire)){state->sent=1;sent=all_current(&p)&&clock_port(&now,&p)&&now<ack.expires_at;goto done;}
  if(count>=0||(errno!=EAGAIN&&errno!=EWOULDBLOCK))goto done;
  const struct timespec delay={.tv_sec=0,.tv_nsec=1000000};
  if(clock_nanosleep(CLOCK_MONOTONIC,0,&delay,NULL))goto done;
 }
done:
 memset(copy,0,sizeof(copy));memset(wire,0,sizeof(wire));return sent;
}
static int parent_port(struct imortal_receiver_result_claim claim,void *opaque){
 (void)claim;return identity(opaque);
}
static int commit_port(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,
 const uint8_t bundle[264],struct imortal_registry_receipt *ack,void *opaque){
 struct operation *p=opaque;
 return identity(p)&&p->ports.commit(claim,challenge,bundle,ack,p->ports.context)==1&&identity(p);
}
int imortal_receiver_export_factory_run(struct imortal_receiver_export_factory *state,
 const struct imortal_receiver_result_channel *destination,const struct imortal_receiver_peers *peers,
 const struct imortal_receiver_result_claim *claim,const struct imortal_provider_authority authorities[2],
 const struct imortal_registry_profile *root,const struct imortal_receiver_export_ports *ports){
 if(!state||state->used)return 0;
 state->used=1;state->sent=0;
 if(state->stream.used||state->output.used||!destination||!peers||!claim||!authorities||!root||!ports||
  !ports->clock||!ports->current||!ports->consume||!ports->identity||!ports->parent_identity||!ports->admitted||!ports->commit)return 0;
 struct operation p={.destination=*destination,.peers=*peers,.claim=*claim,.authorities={authorities[0],authorities[1]},.root=*root,.ports=*ports};
 uint8_t challenge[IMORTAL_RECEIVER_CHALLENGE_SIZE]={0},bundle[264]={0},digest[32];int result=0;
 if(clock_gettime(CLOCK_MONOTONIC,&p.started))goto done;
 p.last=p.started;
 if(p.destination.version!=1||!p.destination.creator_uid||!p.destination.creator_gid||
  memcmp(p.destination.binding,p.claim.channel_binding,32)||memcmp(p.peers.workload,p.claim.message.workload,32)||
  !imortal_receiver_peers_check(&p.peers,digest)||memcmp(digest,p.claim.message.peer_digest,32)||
  imortal_runtime_guard_init()||!all_current(&p)||
  !imortal_receiver_challenge_encode(p.authorities,&p.claim.message,challenge)||
  !imortal_receiver_stream_begin(&state->stream,&p.peers,&p.claim.message))goto done;
 size_t offset=0;
 for(unsigned step=0;step<1024;step++){
  if(!fresh(&p))goto done;
  if(offset<sizeof(challenge)){
   if(!all_current(&p))goto done;
   ssize_t count=send(6,challenge+offset,sizeof(challenge)-offset,MSG_DONTWAIT|MSG_NOSIGNAL);
   if(count<0){if(errno!=EAGAIN&&errno!=EWOULDBLOCK)goto done;}
   else {if(!count||(size_t)count>sizeof(challenge)-offset)goto done;offset+=(size_t)count;}
  }else{
   int parsed=imortal_receiver_stream_step(&state->stream,bundle);
   if(parsed<0)goto done;
   if(parsed==1){
    struct imortal_receiver_export_ports wrapped={clock_port,current_port,consume_port,identity_port,parent_port,admitted_port,commit_port,&p};
    result=imortal_receiver_export_run(&state->output,&p.destination,&p.peers,&p.claim,p.authorities,&p.root,bundle,sizeof(bundle),&wrapped);
    state->sent=state->output.sent;
    if(!fresh(&p))result=0;
    goto done;
   }
  }
  const struct timespec delay={.tv_sec=0,.tv_nsec=10000000};
  if(clock_nanosleep(CLOCK_MONOTONIC,0,&delay,NULL))goto done;
 }
done:
 memset(challenge,0,sizeof(challenge));memset(bundle,0,sizeof(bundle));
 memset(state->stream.packet,0,sizeof(state->stream.packet));state->stream.phase=3;return result;
}
