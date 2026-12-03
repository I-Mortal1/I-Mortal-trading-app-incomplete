#define _POSIX_C_SOURCE 200809L
#include "receiver_message.h"
#include "runtime_guard.h"
#include <openssl/evp.h>
#include <string.h>
#include <time.h>
static int nonzero(const uint8_t *p,unsigned length){unsigned found=0;for(unsigned i=0;i<length;i++)found|=p[i];return found!=0;}
int imortal_receiver_message_requests(const struct imortal_receiver_message *input,struct imortal_provider_request out[2]){
 if(!input||!out)return 0;
 const struct imortal_receiver_message m=*input;
 memset(out,0,2*sizeof(*out));
 const uint8_t *fields[]={m.workload,m.peer_digest,m.account,m.session,m.frame_sha256,m.nonce,m.role_bindings[0],m.role_bindings[1]};
 if(m.started_at>INT64_MAX-15||!nonzero(m.request_id,16)||!memcmp(m.role_bindings[0],m.role_bindings[1],32))return 0;
 for(unsigned i=0;i<8;i++)if(!nonzero(fields[i],32))return 0;
 static const char domain[]="I-MORTAL:RECEIVER-MESSAGE:V1";
 struct imortal_provider_request requests[2]={{0}};
 for(unsigned role=0;role<2;role++){
  EVP_MD_CTX *ctx=EVP_MD_CTX_new();if(!ctx)return 0;
  uint8_t identity[12];identity[0]=identity[1]=identity[2]=0;identity[3]=(uint8_t)(role+1);
  for(unsigned i=0;i<8;i++)identity[11-i]=(uint8_t)(m.started_at>>(8*i));
  int valid=EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1&&EVP_DigestUpdate(ctx,domain,sizeof(domain))==1&&
   EVP_DigestUpdate(ctx,identity,sizeof(identity))==1;
  for(unsigned i=0;valid&&i<6;i++)valid=EVP_DigestUpdate(ctx,fields[i],32)==1;
  unsigned length=0;
  if(valid)valid=EVP_DigestUpdate(ctx,m.request_id,16)==1&&EVP_DigestUpdate(ctx,m.role_bindings[role],32)==1&&
   EVP_DigestFinal_ex(ctx,requests[role].channel_digest,&length)==1&&length==32;
  EVP_MD_CTX_free(ctx);if(!valid)return 0;
  requests[role].role=role+1;requests[role].started_at=m.started_at;
  memcpy(requests[role].workload,m.workload,32);memcpy(requests[role].nonce,m.nonce,32);
  memcpy(requests[role].role_binding,m.role_bindings[role],32);
 }
 memcpy(out,requests,sizeof(requests));return 1;
}
struct ports {
 imortal_provider_clock clock;imortal_receiver_message_current current;
 imortal_receiver_message_consume consume;void *context;
 struct imortal_receiver_message message;uint64_t last;unsigned observed;
 struct timespec started;
};
static int clock_port(uint64_t *value,void *context){
 struct ports *p=context;struct timespec now;
 if(p->clock(value,p->context)!=1||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->started.tv_sec||
  (now.tv_sec==p->started.tv_sec&&now.tv_nsec<p->started.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;
 if(seconds>15||(seconds==15&&now.tv_nsec>=p->started.tv_nsec)||*value<p->message.started_at||
  *value-p->message.started_at>=15||(p->observed&&*value<p->last))return 0;
 p->last=*value;p->observed=1;return 1;
}
static int current_port(struct imortal_provider_authority a,struct imortal_provider_request q,void *context){
 struct ports *p=context;struct imortal_provider_request expected[2];
 if(!imortal_receiver_message_requests(&p->message,expected)||q.role<1||q.role>2||
   memcmp(q.channel_digest,expected[q.role-1].channel_digest,32))return 0;
 return p->current(a,p->message,p->context);
}
static int consume_port(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t expires,void *context){
 struct ports *p=context;struct imortal_provider_request expected[2];
 if(!imortal_receiver_message_requests(&p->message,expected)||a.role!=1||b.role!=2||
  memcmp(a.channel_digest,expected[0].channel_digest,32)||memcmp(b.channel_digest,expected[1].channel_digest,32))return 0;
 return p->consume(p->message,expires,p->context);
}
int imortal_receiver_message_verify(struct imortal_receiver_message_attempt *attempt,
 const struct imortal_provider_authority authorities[2],const struct imortal_receiver_message *message,
 const struct imortal_provider_receipt receipts[2],imortal_provider_clock clock,
 imortal_receiver_message_current current,imortal_receiver_message_consume consume,void *context){
 if(!attempt||attempt->used)return 0;
 attempt->used=1;attempt->verified=0;
 if(!authorities||!message||!receipts||!clock||!current||!consume||imortal_runtime_guard_check())return 0;
 struct ports ports={.clock=clock,.current=current,.consume=consume,.context=context,.message=*message};
 struct imortal_provider_request requests[2];
 if(clock_gettime(CLOCK_MONOTONIC,&ports.started)||!imortal_receiver_message_requests(&ports.message,requests)||
   !imortal_provider_admission_verify(authorities,requests,receipts,clock_port,current_port,consume_port,&ports)||
   imortal_runtime_guard_check())return 0;
 attempt->verified=1;return 1;
}
