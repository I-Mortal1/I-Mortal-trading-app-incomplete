#include "receiver_principal.h"
#include "runtime_guard.h"
#include <openssl/sha.h>
#include <string.h>
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[size-i-1]=(uint8_t)(n>>(8*i));}
static uint64_t number(const uint8_t *p,unsigned size){uint64_t n=0;for(unsigned i=0;i<size;i++)n=(n<<8)|p[i];return n;}
static int nonzero(const uint8_t *p,unsigned size){unsigned n=0;for(unsigned i=0;i<size;i++)n|=p[i];return n!=0;}
int imortal_receiver_principal_claim(const struct imortal_receiver_result_claim *c,uint8_t out[352]){
 if(!out)return 0;
 memset(out,0,352);
 if(!c||c->started_at>INT64_MAX-15||c->message.started_at>INT64_MAX-15||
    !nonzero(c->parent_nonce,32)||!nonzero(c->channel_binding,32)||!memcmp(c->parent_nonce,c->message.nonce,32))return 0;
 struct imortal_provider_request requests[2];if(!imortal_receiver_message_requests(&c->message,requests))return 0;
 put(out,c->started_at,8);put(out+8,c->message.started_at,8);memcpy(out+16,c->parent_nonce,32);memcpy(out+48,c->channel_binding,32);
 memcpy(out+80,c->message.workload,32);memcpy(out+112,c->message.peer_digest,32);memcpy(out+144,c->message.account,32);
 memcpy(out+176,c->message.session,32);memcpy(out+208,c->message.frame_sha256,32);memcpy(out+240,c->message.request_id,16);
 memcpy(out+256,c->message.nonce,32);memcpy(out+288,c->message.role_bindings[0],32);memcpy(out+320,c->message.role_bindings[1],32);return 1;
}
static int decode(const struct imortal_receiver_result_claim *c,const uint8_t *p,struct imortal_receiver_principal *out){
 uint64_t expiry=number(p+24,8);if(expiry%1000||expiry/1000>c->started_at+15||expiry/1000>c->message.started_at+15)return 0;
 struct imortal_receiver_principal principal={0};char *ids[]={principal.account,principal.agent,principal.device,principal.session};
 for(unsigned i=0;i<4;i++){
  unsigned n=(unsigned)number(p+80+i*258,2);if(!n||n>160)return 0;
  for(unsigned j=0;j<n;j++){uint8_t ch=p[82+i*258+j];if(!((ch>='a'&&ch<='z')||(ch>='A'&&ch<='Z')||(ch>='0'&&ch<='9')||ch=='-'||ch=='_'||ch==':'||ch=='.'))return 0;}
  memcpy(ids[i],p+82+i*258,n);
 }
 uint8_t canonical[1112];if(!imortal_receiver_control_encode(3,1,expiry,c,&principal,canonical)||memcmp(canonical,p,1112))return 0;
 *out=principal;return 1;
}
int imortal_receiver_principal_challenge(const struct imortal_receiver_result_claim *c,const uint8_t *p,size_t size,struct imortal_registry_challenge *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));uint8_t claim[352];struct imortal_receiver_principal principal;
 if(!p||size!=1296||!imortal_receiver_principal_claim(c,claim)||!decode(c,p,&principal))return 0;
 static const uint8_t domain[]="I-MORTAL:MODEL-PRINCIPAL:V1";
 uint8_t transcript[sizeof(domain)+352+1112];memcpy(transcript,domain,sizeof(domain));memcpy(transcript+sizeof(domain),claim,352);memcpy(transcript+sizeof(domain)+352,p,1112);
 struct imortal_registry_challenge q={.action=IMORTAL_REGISTRY_CURRENT,.started_at=c->started_at};
 if(!SHA256(transcript,sizeof(transcript),q.request_digest))return 0;
 memcpy(q.engine_binding,c->message.workload,32);memcpy(q.nonce,c->parent_nonce,32);*out=q;return 1;
}
int imortal_receiver_principal_verify(const struct imortal_receiver_result_claim *input,const struct imortal_registry_profile *profile,
 const uint8_t *packet,size_t size,imortal_registry_clock clock,imortal_registry_admission admission,
 imortal_receiver_principal_current current,void *context,struct imortal_receiver_principal *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));
 if(!input||!profile||!packet||size!=1296||!clock||!admission||!current||imortal_runtime_guard_check())return 0;
 const struct imortal_receiver_result_claim c=*input;const struct imortal_registry_profile trusted=*profile;
 uint8_t copy[1296];memcpy(copy,packet,sizeof(copy));
 struct imortal_registry_challenge q;struct imortal_receiver_principal principal;
 if(!imortal_receiver_principal_challenge(&c,copy,size,&q)||!decode(&c,copy,&principal))return 0;
 const uint8_t *r=copy+1112;struct imortal_registry_receipt receipt={0};
 receipt.action=(unsigned)number(r,4);receipt.result=(unsigned)number(r+4,4);memcpy(receipt.engine_binding,r+8,32);memcpy(receipt.nonce,r+40,32);memcpy(receipt.request_digest,r+72,32);
 receipt.issued_at=number(r+104,8);receipt.expires_at=number(r+112,8);memcpy(receipt.signature,r+120,64);
 uint64_t before=0,after=0,expiry=number(copy+24,8)/1000;
 if(receipt.expires_at!=expiry||receipt.issued_at<c.started_at||receipt.issued_at<c.message.started_at||
    clock(&before,context)!=1||before<c.started_at||before<c.message.started_at||before>=expiry||
    current(c,q.request_digest,context)!=1||!imortal_registry_verify(&trusted,&q,&receipt,clock,admission,context)||
    current(c,q.request_digest,context)!=1||clock(&after,context)!=1||after<before||after>=expiry||imortal_runtime_guard_check())return 0;
 *out=principal;return 1;
}
int imortal_receiver_principal_resolve(struct imortal_receiver_result_claim claim,
 struct imortal_receiver_principal *out,void *opaque){
 if(!out)return 0;
 memset(out,0,sizeof(*out));
 if(!opaque||imortal_runtime_guard_check())return 0;
 const struct imortal_receiver_principal_mapper mapper=*(const struct imortal_receiver_principal_mapper *)opaque;
 return imortal_receiver_principal_verify(&claim,&mapper.profile,mapper.projection,sizeof(mapper.projection),
  mapper.clock,mapper.admission,mapper.current,mapper.context,out);
}
