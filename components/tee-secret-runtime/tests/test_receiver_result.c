#define _POSIX_C_SOURCE 200809L
/* Synthetic in-memory signing fixtures only. Never included in release archive. */
#include "receiver_result.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <inttypes.h>
#include <stdlib.h>
#include <time.h>
static void be(unsigned char *p,uint64_t n,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(unsigned char)(n>>(8*i));}
static void sign_fixture(EVP_PKEY *key,struct imortal_provider_authority a,struct imortal_provider_request q,struct imortal_provider_receipt *r){
    /* Independent fixed-offset encoding, including the domain's terminating NUL. */
    static const unsigned char domain[]="I-MORTAL:PROVIDER-ADMISSION:V1";
    unsigned char data[sizeof(domain)+200],der[80];memcpy(data,domain,sizeof(domain));unsigned char *p=data+sizeof(domain);
    be(p,q.role,4);be(p+4,a.version,8);memcpy(p+12,a.fingerprint,32);memcpy(p+44,q.workload,32);memcpy(p+76,q.role_binding,32);memcpy(p+108,q.channel_digest,32);memcpy(p+140,q.nonce,32);be(p+172,q.started_at,8);be(p+180,r->issued_at,8);be(p+188,r->expires_at,8);be(p+196,r->approved,4);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t length=sizeof(der);assert(ctx&&EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)==1&&EVP_DigestSign(ctx,der,&length,data,sizeof(data))==1);EVP_MD_CTX_free(ctx);
    const unsigned char *position=der;ECDSA_SIG *signature=d2i_ECDSA_SIG(NULL,&position,(long)length);assert(signature);const BIGNUM *x,*y;ECDSA_SIG_get0(signature,&x,&y);BIGNUM *order=NULL,*half=NULL,*low=BN_dup(y);assert(BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));half=BN_dup(order);assert(low&&half&&BN_rshift1(half,half));if(BN_cmp(low,half)>0)assert(BN_sub(low,order,low));assert(BN_bn2binpad(x,r->signature,32)==32&&BN_bn2binpad(low,r->signature+32,32)==32);BN_free(low);BN_free(half);BN_free(order);ECDSA_SIG_free(signature);
}


static unsigned mode,monotonic_fault,monotonic_calls;
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t c,struct timespec *t){int result=__real_clock_gettime(c,t);if(!result&&c==CLOCK_MONOTONIC&&monotonic_fault){monotonic_calls++;if(monotonic_fault==3||monotonic_calls>1)t->tv_sec+=monotonic_fault==2?-16:16;}return result;}
static void hex32(const uint8_t input[32],char output[65]){for(unsigned i=0;i<32;i++)assert(snprintf(output+2*i,3,"%02x",input[i])==2);}
static void raw_sign(EVP_PKEY *key,const uint8_t *data,size_t size,uint8_t output[64]){
 uint8_t der[80];size_t length=sizeof(der);EVP_MD_CTX *ctx=EVP_MD_CTX_new();assert(ctx&&EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)==1&&EVP_DigestSign(ctx,der,&length,data,size)==1);EVP_MD_CTX_free(ctx);
 const uint8_t *at=der;ECDSA_SIG *signature=d2i_ECDSA_SIG(NULL,&at,(long)length);assert(signature);const BIGNUM *r,*s;ECDSA_SIG_get0(signature,&r,&s);BIGNUM *order=NULL,*half=NULL,*low=BN_dup(s);assert(BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));half=BN_dup(order);assert(half&&low&&BN_rshift1(half,half));if(BN_cmp(low,half)>0)assert(BN_sub(low,order,low));assert(BN_bn2binpad(r,output,32)==32&&BN_bn2binpad(low,output+32,32)==32);BN_free(order);BN_free(half);BN_free(low);ECDSA_SIG_free(signature);
}
static void root_sign(EVP_PKEY *key,const struct imortal_registry_profile *profile,struct imortal_registry_receipt *ack){
 char engine[65],nonce[65],request[65],payload[1024],domain[1024],payload_hex[65],key_hex[65];uint8_t hash[32],fingerprint[32];hex32(ack->engine_binding,engine);hex32(ack->nonce,nonce);hex32(ack->request_digest,request);
 int n=snprintf(payload,sizeof(payload),"{\"action\":\"commit\",\"engine_binding\":\"%s\",\"expires_at\":%" PRIu64 ",\"issued_at\":%" PRIu64 ",\"nonce\":\"%s\",\"protocol\":\"imortal-native-reference-receipt-v1\",\"request_digest\":\"%s\",\"result\":true}",engine,ack->expires_at,ack->issued_at,nonce,request);assert(n>0&&(size_t)n<sizeof(payload)&&SHA256((const uint8_t *)payload,(size_t)n,hash)&&SHA256(profile->public_key_der,profile->public_key_length,fingerprint));hex32(hash,payload_hex);hex32(fingerprint,key_hex);
 n=snprintf(domain,sizeof(domain),"{\"algorithm\":\"EC_SIGN_P256_SHA256\",\"key_fingerprint\":\"%s\",\"key_version\":\"%s\",\"payload_sha256\":\"%s\",\"protocol\":\"imortal-protected-signature-v2\",\"role\":\"checkpoint\"}",key_hex,profile->key_version,payload_hex);assert(n>0&&(size_t)n<sizeof(domain));raw_sign(key,(const uint8_t *)domain,(size_t)n,ack->signature);
}
static void bundle_encode(const struct imortal_receiver_message *m,const struct imortal_provider_receipt receipts[2],uint8_t bundle[264]){
 struct imortal_provider_request requests[2];assert(imortal_receiver_message_requests(m,requests));memcpy(bundle,"IMMR0001",8);memcpy(bundle+8,requests[0].channel_digest,32);memcpy(bundle+40,requests[1].channel_digest,32);
 for(unsigned i=0;i<2;i++){uint8_t *r=bundle+72+i*96;memcpy(r,"IMPA0001",8);be(r+8,i+1,4);be(r+12,1,4);be(r+16,receipts[i].issued_at,8);be(r+24,receipts[i].expires_at,8);memcpy(r+32,receipts[i].signature,64);}
}
struct ports {unsigned clocks;int used;uint64_t now;struct imortal_receiver_result_claim *original;struct imortal_registry_profile *root;uint8_t *wire;};
static int clock_port(uint64_t *now,void *opaque){struct ports *p=opaque;p->clocks++;*now=p->now;
 if(mode==30&&p->clocks>1)*now=1000;
 if(mode==31&&p->clocks>1)*now=1010;
 return mode!=29;}
static int admitted_port(struct imortal_registry_profile profile,void *opaque){struct ports *p=opaque;(void)profile;
 return mode!=23&&!(mode==24&&p->used);}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *opaque){struct ports *p=opaque;(void)a;(void)m;
 return mode!=25&&!(mode==26&&p->used);}
static int identity_port(struct imortal_receiver_result_claim claim,void *opaque){struct ports *p=opaque;
 if(mode==54){p->original->message.account[0]^=1;p->root->key_version[0]='x';p->wire[0]^=1;}return mode!=27&&!(mode==28&&p->used)&&claim.message.account[0]==3&&claim.message.session[0]==4&&claim.channel_binding[0]==13;}
static int adopt_port(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,uint64_t expires,void *opaque){struct ports *p=opaque;assert(claim.parent_nonce[0]==12&&challenge.action==1&&expires==1010);if(p->used)return 0;p->used=1;
 if(mode==55)p->now=1010;
 if(mode==56)monotonic_fault=3;
 return 1;}
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 struct imortal_receiver_result_claim claim={.started_at=1000,.message={.started_at=1000}};memset(claim.parent_nonce,12,32);memset(claim.channel_binding,13,32);struct imortal_receiver_message *m=&claim.message;
 memset(m->workload,1,32);memset(m->peer_digest,2,32);memset(m->account,3,32);memset(m->session,4,32);memset(m->frame_sha256,5,32);memset(m->nonce,6,32);memset(m->request_id,7,16);memset(m->role_bindings[0],8,32);memset(m->role_bindings[1],9,32);
 EVP_PKEY *keys[3];struct imortal_provider_authority a[2]={{0}};struct imortal_registry_profile root={0};
 for(unsigned i=0;i<3;i++)keys[i]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");
 for(unsigned i=0;i<2;i++){assert(keys[i]);a[i].role=i+1;a[i].version=7;uint8_t *at=a[i].public_key_der;int n=i2d_PUBKEY(keys[i],&at);assert(n>0&&n<=128);a[i].public_key_length=(size_t)n;assert(SHA256(a[i].public_key_der,(size_t)n,a[i].fingerprint));}
 assert(keys[2]);uint8_t *at=root.public_key_der;int n=i2d_PUBKEY(keys[2],&at);assert(n>0&&n<=128);root.public_key_length=(size_t)n;strcpy(root.key_version,"projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-result/cryptoKeyVersions/1");
 if(mode==16){memcpy(root.public_key_der,a[0].public_key_der,a[0].public_key_length);root.public_key_length=a[0].public_key_length;}
 if(mode==17){a[1]=a[0];a[1].role=2;}
 struct imortal_provider_request requests[2];assert(imortal_receiver_message_requests(m,requests));struct imortal_provider_receipt receipts[2]={{0}};
 for(unsigned i=0;i<2;i++){receipts[i].approved=1;receipts[i].issued_at=1000;receipts[i].expires_at=1010;struct imortal_provider_request q=requests[i];
 if(mode==51)memset(q.channel_digest,11,32);
  sign_fixture(keys[mode==17?0:i],a[i],q,&receipts[i]);}
 uint8_t bundle[264];bundle_encode(m,receipts,bundle);
 if(mode==10)bundle[104]^=1;
 struct imortal_registry_challenge challenge;assert(imortal_receiver_result_challenge(&claim,a,bundle,264,&challenge));struct imortal_registry_receipt ack={.action=1,.result=1,.issued_at=1000,.expires_at=mode==18?1001:1010};memcpy(ack.engine_binding,challenge.engine_binding,32);memcpy(ack.nonce,challenge.nonce,32);memcpy(ack.request_digest,challenge.request_digest,32);root_sign(keys[mode==16||mode==52?0:2],&root,&ack);
 uint8_t wire[521]={0};assert(imortal_receiver_result_encode(&claim,a,bundle,264,&ack,wire));
 if(mode==65){assert(fwrite(a[0].fingerprint,1,32,stdout)==32&&fwrite(a[1].fingerprint,1,32,stdout)==32&&fwrite(wire,1,520,stdout)==520);for(unsigned i=0;i<3;i++)EVP_PKEY_free(keys[i]);return 0;}
 for(unsigned i=0;i<3;i++)EVP_PKEY_free(keys[i]);
 switch(mode){
 case 1:wire[0]^=1;break;case 2:wire[8]^=1;break;case 3:wire[40]^=1;break;
 case 4:m->account[0]^=1;break;case 5:m->session[0]^=1;break;case 6:m->request_id[0]^=1;break;case 7:m->frame_sha256[0]^=1;break;case 8:m->nonce[0]^=1;break;
 case 9:wire[176]^=1;break;case 11:wire[456]^=1;break;case 12:wire[376]^=1;break;case 13:claim.channel_binding[0]^=1;break;case 14:claim.parent_nonce[0]^=1;break;case 15:root.key_version[strlen(root.key_version)-1]='2';break;
 case 19:be(wire+448,1011,8);break;case 20:claim.started_at=UINT64_MAX;break;case 21:m->workload[0]^=1;break;
 case 44:wire[339]=0;break;case 45:wire[343]=2;break;case 46:wire[344]^=1;break;case 47:wire[408]^=1;break;
 case 48:root.public_key_der[root.public_key_length++]=0;break;
 case 49:memcpy(claim.parent_nonce,m->nonce,32);memcpy(wire+8,m->nonce,32);break;case 50:memset(claim.channel_binding,0,32);memset(wire+40,0,32);break;
 case 53:memset(wire+488,255,32);break;case 59:memset(wire+456,0,64);break;case 60:root.key_version[10]='"';break;case 61:claim.started_at=INT64_MAX;break;case 62:memcpy(wire,"success!",8);break;case 63:wire[339]=2;break;case 64:a[0].fingerprint[0]^=1;break;
 }
 struct ports p={.used=mode==22,.now=1001,.original=&claim,.root=&root,.wire=wire};struct imortal_receiver_result_attempt initial={0};
 if(mode==0){assert(!imortal_receiver_result_verify(&initial,&claim,a,&root,wire,520,clock_port,current_port,admitted_port,identity_port,adopt_port,&p));assert(initial.used&&!initial.verified);}
 assert(!imortal_runtime_guard_init());
 if(mode==57)monotonic_fault=2;
 if(mode==58)monotonic_fault=1;
 struct imortal_receiver_result_attempt attempt={0};
 if(mode==43)attempt.used=1;
 const struct imortal_receiver_result_claim original_claim=claim;const struct imortal_registry_profile original_root=root;uint8_t original_wire[521];memcpy(original_wire,wire,sizeof(wire));
 int accepted=imortal_receiver_result_verify(&attempt,mode==37?NULL:&claim,mode==38?NULL:a,mode==39?NULL:&root,mode==40?NULL:wire,mode==41?519:mode==42?521:520,
  mode==32?NULL:clock_port,mode==33?NULL:current_port,mode==34?NULL:admitted_port,mode==35?NULL:identity_port,mode==36?NULL:adopt_port,&p);
 assert(accepted==(mode==0||mode==54)&&attempt.used&&attempt.verified==(unsigned)accepted);
 if(mode==24||mode==26||mode==28||mode==55||mode==56)assert(p.used);
 if(accepted){claim=original_claim;root=original_root;memcpy(wire,original_wire,sizeof(wire));mode=0;struct imortal_receiver_result_attempt replay={0};assert(!imortal_receiver_result_verify(&replay,&claim,a,&root,wire,520,clock_port,current_port,admitted_port,identity_port,adopt_port,&p));}
 struct imortal_receiver_result_attempt saved=attempt;assert(!imortal_receiver_result_verify(&attempt,&claim,a,&root,wire,520,clock_port,current_port,admitted_port,identity_port,adopt_port,&p));assert(!memcmp(&saved,&attempt,sizeof(saved)));
 return 0;
}
