#include "consume_codec_v1.h"
static const uint8_t request_domain[32]="I_MORTAL:CONSUME-REQUEST:V1";
static const uint8_t report_domain[32]="I_MORTAL:CONSUME-REPORT:V1";
static int separate(const void *a,size_t an,const void *b,size_t bn){
 uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
 return a&&b&&x<=UINTPTR_MAX-an&&y<=UINTPTR_MAX-bn&&(x+an<=y||y+bn<=x);
}
static void clear(uint8_t *p,size_t n){for(size_t i=0;i<n;i++)p[i]=0;}
static void copy(uint8_t *out,const uint8_t *in,size_t n){for(size_t i=0;i<n;i++)out[i]=in[i];}
static int equal(const uint8_t *a,const uint8_t *b,size_t n){unsigned v=0;for(size_t i=0;i<n;i++)v|=a[i]^b[i];return v==0;}
static int nonzero(const uint8_t p[32]){unsigned v=0;for(unsigned i=0;i<32;i++)v|=p[i];return v!=0;}
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-i-1]=(uint8_t)(v>>(8*i));}
static uint64_t take(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|p[i];return v;}
static int valid(const struct I_Mortal_consume_request_v1 *r){
 return r->epoch&&r->epoch<((uint64_t)1<<63)&&r->started&&r->expires<=253402300799ULL&&
  r->expires>r->started&&r->expires-r->started<=5&&nonzero(r->authority_namespace)&&
  nonzero(r->reservation_key)&&nonzero(r->claim_digest)&&nonzero(r->challenge)&&nonzero(r->consumer_binding);
}
int I_Mortal_consume_request_v1_encode(uint8_t out[224],const struct I_Mortal_consume_request_v1 *expected){
 if(!out||(expected&&!separate(out,224,expected,sizeof(*expected))))return 0;
 clear(out,224);if(!expected)return 0;
 const struct I_Mortal_consume_request_v1 r=*expected;if(!valid(&r))return 0;
 copy(out,request_domain,32);put(out+32,r.epoch,8);put(out+40,r.started,8);put(out+48,r.expires,8);
 copy(out+64,r.authority_namespace,32);copy(out+96,r.reservation_key,32);copy(out+128,r.claim_digest,32);
 copy(out+160,r.challenge,32);copy(out+192,r.consumer_binding,32);return 1;
}
int I_Mortal_consume_request_v1_match(const struct I_Mortal_consume_request_v1 *expected,const uint8_t *wire,size_t length){
 if(!expected||!wire||length!=224)return 0;
 uint8_t canonical[224];return I_Mortal_consume_request_v1_encode(canonical,expected)&&equal(canonical,wire,224);
}
int I_Mortal_consume_unsigned_report_v1_parse(uint32_t *out,const struct I_Mortal_consume_request_v1 *expected,const uint8_t *wire,size_t length){
 if(!out||(expected&&!separate(out,sizeof(*out),expected,sizeof(*expected)))||
    (wire&&length&&!separate(out,sizeof(*out),wire,length)))return 0;
 *out=0;if(!expected||!wire||length!=224)return 0;
 const struct I_Mortal_consume_request_v1 r=*expected;
 uint8_t request[224],snapshot[224],reply[224],hash[32]={0};
 if(!I_Mortal_consume_request_v1_encode(request,&r))return 0;
 copy(snapshot,request,224);copy(reply,wire,224);
 if(!equal(reply,report_domain,32)||!equal(reply+64,r.reservation_key,32)||!equal(reply+96,r.claim_digest,32)||
    !equal(reply+128,r.challenge,32)||!equal(reply+160,r.consumer_binding,32)||take(reply+192,8)!=r.epoch)return 0;
 uint64_t outcome=take(reply+200,4);if(outcome<1||outcome>3)return 0;
 for(unsigned i=204;i<224;i++)if(reply[i])return 0;
 if(I_Mortal_consume_request_sha256_v1(hash,request)!=1||!equal(request,snapshot,224)||!equal(reply+32,hash,32))return 0;
 *out=(uint32_t)outcome;return 1;
}
