#define _POSIX_C_SOURCE 200809L
#include "receiver_result.h"
#include "runtime_guard.h"
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <string.h>
#include <time.h>
static int nonzero(const uint8_t *p,unsigned size){unsigned n=0;for(unsigned i=0;i<size;i++)n|=p[i];return n!=0;}
static void put(uint8_t *p,uint64_t value,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(uint8_t)(value>>(8*i));}
static uint64_t number(const uint8_t *p,unsigned size){uint64_t n=0;for(unsigned i=0;i<size;i++)n=(n<<8)|p[i];return n;}
int imortal_receiver_result_challenge(const struct imortal_receiver_result_claim *input,
 const struct imortal_provider_authority authorities[2],const uint8_t *bundle,size_t size,
 struct imortal_registry_challenge *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));
 if(!input||!authorities||!bundle||size!=IMORTAL_RECEIVER_BUNDLE_SIZE)return 0;
 const struct imortal_receiver_result_claim claim=*input;
 if(claim.started_at>INT64_MAX-15||!nonzero(claim.parent_nonce,32)||!nonzero(claim.channel_binding,32)||
  !memcmp(claim.parent_nonce,claim.message.nonce,32))return 0;
 struct imortal_provider_receipt decoded[2];struct imortal_provider_request requests[2];
 if(!imortal_receiver_bundle_decode(&claim.message,bundle,size,decoded)||!imortal_receiver_message_requests(&claim.message,requests))return 0;
 for(unsigned i=0;i<2;i++)if(authorities[i].role!=i+1||!authorities[i].version||authorities[i].version>INT64_MAX||!nonzero(authorities[i].fingerprint,32))return 0;
 static const char domain[]="I-MORTAL:MODEL-RECEIVER-RESULT:V1";
 EVP_MD_CTX *ctx=EVP_MD_CTX_new();if(!ctx)return 0;
 uint8_t started[8];put(started,claim.started_at,8);
 int valid=EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1&&EVP_DigestUpdate(ctx,domain,sizeof(domain))==1&&
  EVP_DigestUpdate(ctx,claim.parent_nonce,32)==1&&EVP_DigestUpdate(ctx,claim.channel_binding,32)==1&&EVP_DigestUpdate(ctx,started,8)==1;
 for(unsigned i=0;valid&&i<2;i++){
  uint8_t identity[12];put(identity,i+1,4);put(identity+4,authorities[i].version,8);
  valid=EVP_DigestUpdate(ctx,identity,sizeof(identity))==1&&EVP_DigestUpdate(ctx,authorities[i].fingerprint,32)==1&&EVP_DigestUpdate(ctx,requests[i].channel_digest,32)==1;
 }
 struct imortal_registry_challenge challenge={.action=IMORTAL_REGISTRY_COMMIT,.started_at=claim.started_at};unsigned length=0;
 if(valid)valid=EVP_DigestUpdate(ctx,bundle,size)==1&&EVP_DigestFinal_ex(ctx,challenge.request_digest,&length)==1&&length==32;
 EVP_MD_CTX_free(ctx);if(!valid)return 0;
 memcpy(challenge.engine_binding,claim.message.workload,32);memcpy(challenge.nonce,claim.parent_nonce,32);*out=challenge;return 1;
}
static int ack_matches(const struct imortal_receiver_result_claim *claim,const struct imortal_registry_challenge *challenge,
 const struct imortal_registry_receipt *ack,const struct imortal_provider_receipt approvals[2]){
 return ack->action==IMORTAL_REGISTRY_COMMIT&&ack->result==1&&!memcmp(ack->engine_binding,challenge->engine_binding,32)&&
  !memcmp(ack->nonce,challenge->nonce,32)&&!memcmp(ack->request_digest,challenge->request_digest,32)&&
  ack->issued_at>=claim->started_at&&ack->issued_at>=claim->message.started_at&&ack->issued_at<=INT64_MAX-15&&
  ack->expires_at>ack->issued_at&&ack->expires_at<=ack->issued_at+15&&ack->expires_at<=approvals[0].expires_at&&ack->expires_at<=approvals[1].expires_at;
}
int imortal_receiver_result_encode(const struct imortal_receiver_result_claim *input,const struct imortal_provider_authority authorities[2],
 const uint8_t *bundle,size_t size,const struct imortal_registry_receipt *input_ack,uint8_t output[IMORTAL_RECEIVER_RESULT_SIZE]){
 if(!output)return 0;
 if(!input||!input_ack||!bundle||size!=264){memset(output,0,IMORTAL_RECEIVER_RESULT_SIZE);return 0;}
 const struct imortal_receiver_result_claim claim=*input;const struct imortal_registry_receipt ack=*input_ack;
 uint8_t copy[264];memcpy(copy,bundle,sizeof(copy));memset(output,0,IMORTAL_RECEIVER_RESULT_SIZE);
 struct imortal_registry_challenge challenge;struct imortal_provider_receipt approvals[2];
 if(!imortal_receiver_result_challenge(&claim,authorities,copy,sizeof(copy),&challenge)||!imortal_receiver_bundle_decode(&claim.message,copy,sizeof(copy),approvals)||!ack_matches(&claim,&challenge,&ack,approvals))return 0;
 uint8_t packet[IMORTAL_RECEIVER_RESULT_SIZE];memcpy(packet,"IMRS0001",8);memcpy(packet+8,claim.parent_nonce,32);memcpy(packet+40,claim.channel_binding,32);memcpy(packet+72,copy,264);
 uint8_t *record=packet+336;put(record,ack.action,4);put(record+4,ack.result,4);memcpy(record+8,ack.engine_binding,32);memcpy(record+40,ack.nonce,32);memcpy(record+72,ack.request_digest,32);put(record+104,ack.issued_at,8);put(record+112,ack.expires_at,8);memcpy(record+120,ack.signature,64);
 memcpy(output,packet,sizeof(packet));return 1;
}
struct ports {
 struct imortal_receiver_result_claim claim;struct imortal_registry_challenge challenge;
 imortal_provider_clock clock;imortal_receiver_message_current current;
 imortal_registry_admission admitted;imortal_receiver_result_identity identity;
 imortal_receiver_result_adopt adopt;void *context;
 struct timespec started,last_monotonic;uint64_t last_authority;unsigned observed;uint64_t expires;
};
static int budget(struct ports *p){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->last_monotonic.tv_sec||
  (now.tv_sec==p->last_monotonic.tv_sec&&now.tv_nsec<p->last_monotonic.tv_nsec))return 0;
 time_t seconds=now.tv_sec-p->started.tv_sec;if(seconds>15||(seconds==15&&now.tv_nsec>=p->started.tv_nsec))return 0;
 p->last_monotonic=now;return !imortal_runtime_guard_check();
}
static int identity(struct ports *p){return budget(p)&&p->identity(p->claim,p->context)==1&&budget(p);}
static int read_clock(struct ports *p,uint64_t *now){
 if(!budget(p)||p->clock(now,p->context)!=1||!budget(p)||*now<p->claim.started_at||*now<p->claim.message.started_at||
  *now-p->claim.started_at>=15||*now-p->claim.message.started_at>=15||(p->observed&&*now<p->last_authority))return 0;
 p->observed=1;p->last_authority=*now;return 1;
}
static int clock_port(uint64_t *now,void *opaque){struct ports *p=opaque;return identity(p)&&read_clock(p,now)&&identity(p)&&read_clock(p,now);}
static int admitted_port(struct imortal_registry_profile profile,void *opaque){struct ports *p=opaque;return identity(p)&&p->admitted(profile,p->context)==1&&identity(p);}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message message,void *opaque){struct ports *p=opaque;return identity(p)&&p->current(a,message,p->context)==1&&identity(p);}
static int adopt_port(struct imortal_receiver_message message,uint64_t expires,void *opaque){
 struct ports *p=opaque;(void)message;
 if(expires>p->expires)expires=p->expires;
 return identity(p)&&p->adopt(p->claim,p->challenge,expires,p->context)==1&&identity(p);
}
static int independent_key(const struct imortal_registry_profile *root,const struct imortal_provider_authority authorities[2]){
 if(!root->public_key_length||root->public_key_length>128)return 0;
 int valid=0;OSSL_LIB_CTX *library=OSSL_LIB_CTX_new();OSSL_PROVIDER *provider=NULL;EVP_PKEY *keys[3]={NULL,NULL,NULL};
 if(!library||(provider=OSSL_PROVIDER_load(library,"default"))==NULL)goto done;
 const uint8_t *data=root->public_key_der;keys[0]=d2i_PUBKEY_ex(NULL,&data,(long)root->public_key_length,library,"provider=default");
 if(!keys[0]||data!=root->public_key_der+root->public_key_length)goto done;
 for(unsigned i=0;i<2;i++){
  if(!authorities[i].public_key_length||authorities[i].public_key_length>128)goto done;
  data=authorities[i].public_key_der;keys[i+1]=d2i_PUBKEY_ex(NULL,&data,(long)authorities[i].public_key_length,library,"provider=default");
  if(!keys[i+1]||data!=authorities[i].public_key_der+authorities[i].public_key_length||EVP_PKEY_eq(keys[0],keys[i+1])!=0)goto done;
 }
 valid=1;
done:for(unsigned i=0;i<3;i++)EVP_PKEY_free(keys[i]);if(provider)OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(library);return valid;
}
int imortal_receiver_result_verify(struct imortal_receiver_result_attempt *attempt,const struct imortal_receiver_result_claim *input,
 const struct imortal_provider_authority input_authorities[2],const struct imortal_registry_profile *input_root,const uint8_t *wire,size_t size,
 imortal_provider_clock clock,imortal_receiver_message_current current,imortal_registry_admission admitted,
 imortal_receiver_result_identity identity_port,imortal_receiver_result_adopt adopt,void *context){
 if(!attempt||attempt->used)return 0;
 attempt->used=1;attempt->verified=0;
 if(!input||!input_authorities||!input_root||!wire||size!=IMORTAL_RECEIVER_RESULT_SIZE||!clock||!current||!admitted||!identity_port||!adopt||imortal_runtime_guard_check())return 0;
 const struct imortal_receiver_result_claim claim=*input;const struct imortal_registry_profile root=*input_root;
 const struct imortal_provider_authority authorities[2]={input_authorities[0],input_authorities[1]};uint8_t bytes[IMORTAL_RECEIVER_RESULT_SIZE];memcpy(bytes,wire,size);
 if(memcmp(bytes,"IMRS0001",8)||memcmp(bytes+8,claim.parent_nonce,32)||memcmp(bytes+40,claim.channel_binding,32))return 0;
 struct ports ports={.claim=claim,.clock=clock,.current=current,.admitted=admitted,.identity=identity_port,.adopt=adopt,.context=context};
 if(clock_gettime(CLOCK_MONOTONIC,&ports.started))return 0;
 ports.last_monotonic=ports.started;
 struct imortal_provider_receipt approvals[2];
 if(!imortal_receiver_result_challenge(&claim,authorities,bytes+72,264,&ports.challenge)||!imortal_receiver_bundle_decode(&claim.message,bytes+72,264,approvals)||!independent_key(&root,authorities))return 0;
 const uint8_t *record=bytes+336;struct imortal_registry_receipt ack={.action=(unsigned)number(record,4),.result=(unsigned)number(record+4,4),.issued_at=number(record+104,8),.expires_at=number(record+112,8)};
 memcpy(ack.engine_binding,record+8,32);memcpy(ack.nonce,record+40,32);memcpy(ack.request_digest,record+72,32);memcpy(ack.signature,record+120,64);
 if(!ack_matches(&claim,&ports.challenge,&ack,approvals))return 0;
 ports.expires=ack.expires_at;
 struct imortal_receiver_message_attempt message_attempt={0};
 if(!identity(&ports)||!imortal_registry_verify(&root,&ports.challenge,&ack,clock_port,admitted_port,&ports)||
  !imortal_receiver_message_verify(&message_attempt,authorities,&claim.message,approvals,clock_port,current_port,adopt_port,&ports)||
  !imortal_registry_verify(&root,&ports.challenge,&ack,clock_port,admitted_port,&ports)||!identity(&ports))return 0;
 uint64_t now=0;if(!clock_port(&now,&ports)||now>=ack.expires_at||now>=approvals[0].expires_at||now>=approvals[1].expires_at||!budget(&ports))return 0;
 attempt->verified=1;return 1;
}
