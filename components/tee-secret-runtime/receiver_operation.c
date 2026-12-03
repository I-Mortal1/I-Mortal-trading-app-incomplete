#define _POSIX_C_SOURCE 200809L
#include "receiver_operation.h"
#include "runtime_guard.h"
#include "receiver_peer_idle.h"
#include <string.h>
#include <time.h>
struct ports {
 struct imortal_receiver_peers peers;
 struct imortal_receiver_message message;
 imortal_provider_clock clock;
 imortal_receiver_message_current current;
 imortal_receiver_message_consume consume;
 imortal_receiver_identity_current identity;
 void *context;
 struct timespec started;uint64_t last;unsigned observed;
};
static int budget(struct ports *p){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->started.tv_sec||(now.tv_sec==p->started.tv_sec&&now.tv_nsec<p->started.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;return seconds<15||(seconds==15&&now.tv_nsec<p->started.tv_nsec);
}
static int bindings(struct ports *p){
 uint8_t digest[32];
 if(!budget(p)||imortal_runtime_guard_check()||!imortal_receiver_peers_idle_check(&p->peers,digest)||
  memcmp(digest,p->message.peer_digest,32)||memcmp(p->peers.workload,p->message.workload,32))return 0;
 for(unsigned i=0;i<2;i++)if(memcmp(p->peers.peers[i].role_binding,p->message.role_bindings[i],32))return 0;
 return budget(p);
}
static int identity(struct ports *p){
 return bindings(p)&&p->identity(p->peers,p->message,p->context)==1&&bindings(p);
}
static int read_clock(struct ports *p,uint64_t *value){
 if(!bindings(p)||p->clock(value,p->context)!=1||!bindings(p)||*value<p->message.started_at||*value-p->message.started_at>=15||(p->observed&&*value<p->last))return 0;
 p->last=*value;p->observed=1;return 1;
}
static int clock_port(uint64_t *value,void *context){
 struct ports *p=context;return identity(p)&&read_clock(p,value)&&identity(p)&&read_clock(p,value);
}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message message,void *context){
 struct ports *p=context;return identity(p)&&p->current(a,message,p->context)==1&&identity(p);
}
static int consume_port(struct imortal_receiver_message message,uint64_t expires,void *context){
 struct ports *p=context;return identity(p)&&p->consume(message,expires,p->context)==1&&identity(p);
}
int imortal_receiver_operation_run(struct imortal_receiver_operation *state,
 const struct imortal_receiver_peers *peers,const struct imortal_provider_authority authorities[2],
 const struct imortal_receiver_message *message,const struct imortal_provider_receipt receipts[2],
 imortal_provider_clock clock,imortal_receiver_message_current current,
 imortal_receiver_message_consume consume,imortal_receiver_identity_current identity_port,void *context){
 if(!state||state->used)return 0;
 state->used=1;state->verified=0;
 if(!peers||!authorities||!message||!receipts||!clock||!current||!consume||!identity_port||imortal_runtime_guard_check())return 0;
 struct ports ports={.peers=*peers,.message=*message,.clock=clock,.current=current,.consume=consume,.identity=identity_port,.context=context};
 const struct imortal_provider_authority profiles[2]={authorities[0],authorities[1]};
 const struct imortal_provider_receipt proofs[2]={receipts[0],receipts[1]};
 struct imortal_receiver_message_attempt attempt={0};
 if(clock_gettime(CLOCK_MONOTONIC,&ports.started)||!identity(&ports)||!imortal_receiver_message_verify(&attempt,profiles,&ports.message,proofs,clock_port,current_port,consume_port,&ports)||!identity(&ports))return 0;
 uint64_t now=0;
 if(!read_clock(&ports,&now)||now<proofs[0].issued_at||now<proofs[1].issued_at||now>=proofs[0].expires_at||now>=proofs[1].expires_at)return 0;
 state->verified=1;return 1;
}
