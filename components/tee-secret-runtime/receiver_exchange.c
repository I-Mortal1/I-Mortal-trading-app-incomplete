#define _GNU_SOURCE
#include "receiver_exchange.h"
#include "receiver_peer_idle.h"
#include "runtime_guard.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
static int deny(struct imortal_receiver_exchange *s){
 if(s){s->used=1;s->phase=4;s->verified=0;memset(s->packet,0,sizeof(s->packet));memset(s->stream.packet,0,sizeof(s->stream.packet));s->stream.phase=3;}return -1;
}
static int elapsed(struct imortal_receiver_exchange *s){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<s->stream.last.tv_sec||
  (now.tv_sec==s->stream.last.tv_sec&&now.tv_nsec<s->stream.last.tv_nsec))return 0;
 time_t seconds=now.tv_sec-s->stream.started.tv_sec;
 if(seconds>15||(seconds==15&&now.tv_nsec>=s->stream.started.tv_nsec))return 0;
 s->stream.last=now;return !imortal_runtime_guard_check();
}
static int idle(struct imortal_receiver_exchange *s){
 uint8_t digest[32];int enabled=0;socklen_t length=sizeof(enabled);
 return elapsed(s)&&imortal_receiver_peers_idle_check(&s->stream.peers,digest)&&!memcmp(digest,s->stream.message.peer_digest,32)&&
  !getsockopt(6,SOL_SOCKET,SO_PASSCRED,&enabled,&length)&&length==sizeof(enabled)&&enabled==1&&elapsed(s);
}
static int clock_port(uint64_t *value,void *opaque){
 struct imortal_receiver_exchange *s=opaque;
 if(!elapsed(s)||s->clock(value,s->context)!=1||!elapsed(s)||*value<s->stream.message.started_at||
  *value-s->stream.message.started_at>=15||(s->observed&&*value<s->last_authority))return 0;
 s->observed=1;s->last_authority=*value;return 1;
}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){
 struct imortal_receiver_exchange *s=opaque;return elapsed(s)&&s->current(a,m,s->context)==1&&elapsed(s);
}
static int identity_port(struct imortal_receiver_peers p,struct imortal_receiver_message m,void *opaque){
 struct imortal_receiver_exchange *s=opaque;return elapsed(s)&&s->identity(p,m,s->context)==1&&elapsed(s);
}
static int consume_port(struct imortal_receiver_message m,uint64_t expires,void *opaque){
 struct imortal_receiver_exchange *s=opaque;return elapsed(s)&&s->consume(m,expires,s->context)==1&&elapsed(s);
}
int imortal_receiver_exchange_begin(struct imortal_receiver_exchange *s,
 const struct imortal_receiver_peers *peers,const struct imortal_provider_authority authorities[2],
 const struct imortal_receiver_message *message,imortal_provider_clock clock,
 imortal_receiver_message_current current,imortal_receiver_message_consume consume,
 imortal_receiver_identity_current identity,void *context){
 if(!s||s->used)return 0;
 s->used=1;s->phase=4;s->verified=0;s->sent=0;s->steps=0;s->observed=0;
 if(s->stream.used||s->attempt.used||!peers||!authorities||!message||!clock||!current||!consume||!identity||imortal_runtime_guard_check())return 0;
 s->authorities[0]=authorities[0];s->authorities[1]=authorities[1];s->clock=clock;s->current=current;s->consume=consume;s->identity=identity;s->context=context;
 if(!imortal_receiver_challenge_encode(s->authorities,message,s->packet)||!imortal_receiver_stream_begin(&s->stream,peers,message)){deny(s);return 0;}
 uint64_t now=0;
 if(!idle(s)||!identity_port(s->stream.peers,s->stream.message,s)||!idle(s)||!clock_port(&now,s)){deny(s);return 0;}
 for(unsigned i=0;i<2;i++)if(!current_port(s->authorities[i],s->stream.message,s)||!idle(s)){deny(s);return 0;}
 if(!clock_port(&now,s)||!idle(s)){deny(s);return 0;}
 s->phase=1;return 1;
}
int imortal_receiver_exchange_step(struct imortal_receiver_exchange *s){
 if(!s)return -1;
 if(s->phase==3||s->phase==4)return -1;
 if(!s->used||(s->phase!=1&&s->phase!=2)||s->steps>=1024||!elapsed(s))return deny(s);
 s->steps++;
 if(s->phase==1){
  if(s->sent>=sizeof(s->packet)||!idle(s))return deny(s);
  size_t remaining=sizeof(s->packet)-s->sent;
  ssize_t count=send(6,s->packet+s->sent,remaining,MSG_DONTWAIT|MSG_NOSIGNAL);
  if(count<0){if((errno==EAGAIN||errno==EWOULDBLOCK)&&idle(s))return 0;return deny(s);}
  if(!count||(size_t)count>remaining||!elapsed(s))return deny(s);
  s->sent+=(unsigned)count;
  if(s->sent<sizeof(s->packet)){if(!idle(s))return deny(s);return 0;}
  memset(s->packet,0,sizeof(s->packet));s->phase=2;return 0;
 }
 uint8_t bundle[IMORTAL_RECEIVER_BUNDLE_SIZE]={0};int parsed=imortal_receiver_stream_step(&s->stream,bundle);
 if(parsed<0){memset(bundle,0,sizeof(bundle));return deny(s);}if(!parsed)return 0;
 int verified=imortal_receiver_bundle_operation(&s->attempt,&s->stream.peers,s->authorities,&s->stream.message,bundle,sizeof(bundle),
  clock_port,current_port,consume_port,identity_port,s);
 memset(bundle,0,sizeof(bundle));
 if(!verified||!elapsed(s))return deny(s);
 s->phase=3;s->verified=1;return 1;
}
