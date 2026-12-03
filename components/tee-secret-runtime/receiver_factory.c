#define _POSIX_C_SOURCE 200809L
#include "receiver_factory.h"
#include "receiver_peer_idle.h"
#include "runtime_guard.h"
#include <string.h>
#include <time.h>
static int denied(struct imortal_receiver_factory *state){
 state->verified=0;state->exchange.phase=4;state->exchange.verified=0;state->exchange.stream.phase=3;
 memset(state->exchange.packet,0,sizeof(state->exchange.packet));memset(state->exchange.stream.packet,0,sizeof(state->exchange.stream.packet));return 0;
}
static int fresh(const struct timespec *started){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<started->tv_sec||
  (now.tv_sec==started->tv_sec&&now.tv_nsec<started->tv_nsec))return 0;
 time_t seconds=now.tv_sec-started->tv_sec;
 return seconds<15||(seconds==15&&now.tv_nsec<started->tv_nsec);
}
int imortal_receiver_factory_run(struct imortal_receiver_factory *state,
 const struct imortal_receiver_peers *input_peers,const struct imortal_provider_authority input_authorities[2],
 const struct imortal_receiver_message *input_message,imortal_provider_clock clock,
 imortal_receiver_message_current current,imortal_receiver_message_consume consume,
 imortal_receiver_identity_current identity,void *context){
 if(!state||state->used)return 0;
 state->used=1;state->verified=0;
 if(state->exchange.used||!input_peers||!input_authorities||!input_message||!clock||!current||!consume||!identity)return denied(state);
 const struct imortal_receiver_peers peers=*input_peers;
 const struct imortal_provider_authority authorities[2]={input_authorities[0],input_authorities[1]};
 const struct imortal_receiver_message message=*input_message;
 struct timespec started;if(clock_gettime(CLOCK_MONOTONIC,&started))return denied(state);
 uint8_t digest[32];
 if(!imortal_receiver_peers_check(&peers,digest)||memcmp(digest,message.peer_digest,32)||
  memcmp(peers.workload,message.workload,32)||imortal_runtime_guard_init()||!fresh(&started))return denied(state);
 if(!imortal_receiver_exchange_begin(&state->exchange,&peers,authorities,&message,clock,current,consume,identity,context))return denied(state);
 for(unsigned step=0;step<1024;step++){
  if(!fresh(&started)||imortal_runtime_guard_check())return denied(state);
  int result=imortal_receiver_exchange_step(&state->exchange);
  if(result<0)return denied(state);
  if(result==1){
   if(imortal_runtime_guard_check()||!imortal_receiver_peers_idle_check(&peers,digest)||
    memcmp(digest,message.peer_digest,32)||!fresh(&started))return denied(state);
   state->verified=1;return 1;
  }
  const struct timespec delay={.tv_sec=0,.tv_nsec=10000000};
  if(clock_nanosleep(CLOCK_MONOTONIC,0,&delay,NULL))return denied(state);
 }
 return denied(state);
}
