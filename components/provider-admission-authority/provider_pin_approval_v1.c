#define _POSIX_C_SOURCE 200809L
#include "provider_pin_approval_v1.h"
#include "runtime_guard.h"
#include <openssl/sha.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
static atomic_uint attempted;
static int disjoint(const void *a,size_t an,const void *b,size_t bn){uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;return a&&b&&x<=UINTPTR_MAX-an&&y<=UINTPTR_MAX-bn&&(x+an<=y||y+bn<=x);}
static uint64_t take(const uint8_t *p,unsigned n){uint64_t value=0;for(unsigned i=0;i<n;i++)value=(value<<8)|p[i];return value;}
static void put(uint8_t *p,uint64_t value,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(value>>(8*i));}
static int nonzero(const uint8_t value[32]){unsigned v=0;for(unsigned i=0;i<32;i++)v|=value[i];return v!=0;}
static int canonical(const struct imortal_provider_pin_profile_v1 *p,const struct imortal_admission_capsule_pin_v1 *pin){
 const uint8_t *r=pin->expected.bytes;
 if(!pin->device||!pin->inode||!p->receiver_pid||!p->origin_uid||!p->origin_gid||!p->time_namespace_device||!p->time_namespace_inode||
  !nonzero(p->workload)||!nonzero(p->scope)||!nonzero(p->role_bindings[0])||!nonzero(p->role_bindings[1])||!memcmp(p->role_bindings[0],p->role_bindings[1],32)||memcmp(r,"IMAH0001",8))return 0;
 for(unsigned i=0;i<2;i++)if(p->authorities[i].role!=i+1||!p->authorities[i].version||p->authorities[i].version>INT64_MAX||!p->authorities[i].public_key_length||p->authorities[i].public_key_length>128||!nonzero(p->authorities[i].fingerprint))return 0;
 if(!take(r+8,8)||!take(r+16,8)||take(r+24,4)!=p->origin_uid||take(r+28,4)!=p->origin_gid||take(r+128,4)!=p->receiver_pid||
  take(r+136,8)!=p->time_namespace_device||take(r+144,8)!=p->time_namespace_inode||memcmp(r+80,p->scope,32))return 0;
 for(unsigned i=44;i<48;i++)if(r[i])return 0;
 for(unsigned i=132;i<136;i++)if(r[i])return 0;
 for(unsigned i=152;i<192;i++)if(r[i])return 0;
 uint64_t family=take(r+32,4),start=take(r+112,8),end=take(r+120,8);
 if((family!=AF_INET&&family!=AF_INET6)||!take(r+36,4)||take(r+36,4)>65535||!take(r+40,4)||take(r+40,4)>65535||!start||end<=start||end-start<250000000||end-start>5000000000||(end-start)%1000000)return 0;
 unsigned local=0,peer=0;for(unsigned i=0;i<16;i++){if(family==AF_INET&&i>=4&&(r[48+i]||r[64+i]))return 0;local|=r[48+i];peer|=r[64+i];}
 return local&&peer;
}
int imortal_provider_pin_channels_v1(const struct imortal_provider_pin_profile_v1 *profile,const struct imortal_admission_capsule_pin_v1 *pin,uint8_t out[2][32]){
 if(!disjoint(out,64,profile,sizeof(*profile))||!disjoint(out,64,pin,sizeof(*pin)))return 0;
 memset(out,0,64);if(!canonical(profile,pin))return 0;
 static const uint8_t domain[]="I-MORTAL:PUBLIC-HANDOFF-APPROVAL:V1";
 uint8_t message[sizeof(domain)+4+16+192];memcpy(message,domain,sizeof(domain));
 put(message+sizeof(domain)+4,pin->device,8);put(message+sizeof(domain)+12,pin->inode,8);memcpy(message+sizeof(domain)+20,pin->expected.bytes,192);
 for(unsigned i=0;i<2;i++){put(message+sizeof(domain),i+1,4);if(!SHA256(message,sizeof(message),out[i])){memset(out,0,64);return 0;}}
 return 1;
}
struct gate {struct imortal_admission_capsule_pin_v1 pin;imortal_provider_clock clock;imortal_provider_current current;imortal_provider_consume consume;void *context;};
static int live(struct gate *g){
 struct timespec now;if(imortal_runtime_guard_check()||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<0||now.tv_nsec<0||now.tv_nsec>=1000000000||(uint64_t)now.tv_sec>(UINT64_MAX-999999999)/1000000000)return 0;
 uint64_t value=(uint64_t)now.tv_sec*1000000000+(uint64_t)now.tv_nsec;
 return value>=take(g->pin.expected.bytes+112,8)&&value<take(g->pin.expected.bytes+120,8);
}
static int clock_port(uint64_t *now,void *v){struct gate *g=v;return live(g)&&g->clock(now,g->context)==1&&live(g);}
static int current_port(struct imortal_provider_authority a,struct imortal_provider_request q,void *v){struct gate *g=v;return live(g)&&g->current(a,q,g->context)==1&&live(g);}
static int consume_port(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t end,void *v){struct gate *g=v;return live(g)&&g->consume(a,b,end,g->context)==1&&live(g);}
int imortal_provider_pin_approval_once_v1(const struct imortal_provider_pin_profile_v1 *input_profile,const struct imortal_admission_capsule_pin_v1 *input_pin,const struct imortal_provider_request input_requests[2],const struct imortal_provider_receipt input_receipts[2],imortal_provider_clock clock,imortal_provider_current current,imortal_provider_consume consume,void *context,struct imortal_admission_capsule_pin_v1 *out){
 if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)||!disjoint(out,sizeof(*out),input_profile,sizeof(*input_profile))||!disjoint(out,sizeof(*out),input_pin,sizeof(*input_pin))||!disjoint(out,sizeof(*out),input_requests,2*sizeof(*input_requests))||!disjoint(out,sizeof(*out),input_receipts,2*sizeof(*input_receipts)))return 0;
 const struct imortal_provider_pin_profile_v1 profile=*input_profile;const struct imortal_admission_capsule_pin_v1 pin=*input_pin;
 const struct imortal_provider_request requests[2]={input_requests[0],input_requests[1]};const struct imortal_provider_receipt receipts[2]={input_receipts[0],input_receipts[1]};
 memset(out,0,sizeof(*out));uint8_t channels[2][32];
 if(!clock||!current||!consume||!imortal_provider_pin_channels_v1(&profile,&pin,channels))return 0;
 for(unsigned i=0;i<2;i++)if(memcmp(requests[i].workload,profile.workload,32)||memcmp(requests[i].role_binding,profile.role_bindings[i],32)||memcmp(requests[i].channel_digest,channels[i],32))return 0;
 struct gate g={.pin=pin,.clock=clock,.current=current,.consume=consume,.context=context};
 if(!live(&g)||!imortal_provider_admission_verify(profile.authorities,requests,receipts,clock_port,current_port,consume_port,&g)||!live(&g)){memset(out,0,sizeof(*out));return 0;}
 *out=pin;return 1;
}
