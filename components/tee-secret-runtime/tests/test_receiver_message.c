/* Synthetic in-memory signing fixtures only. Never included in release archive. */
#include "../receiver_message.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
static void be(unsigned char *p,uint64_t n,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(unsigned char)(n>>(8*i));}
static void sign_fixture(EVP_PKEY *key,struct imortal_provider_authority a,struct imortal_provider_request q,struct imortal_provider_receipt *r){
    /* Independent fixed-offset encoding, including the domain's terminating NUL. */
    static const unsigned char domain[]="I-MORTAL:PROVIDER-ADMISSION:V1";
    unsigned char data[sizeof(domain)+200],der[80];memcpy(data,domain,sizeof(domain));unsigned char *p=data+sizeof(domain);
    be(p,q.role,4);be(p+4,a.version,8);memcpy(p+12,a.fingerprint,32);memcpy(p+44,q.workload,32);memcpy(p+76,q.role_binding,32);memcpy(p+108,q.channel_digest,32);memcpy(p+140,q.nonce,32);be(p+172,q.started_at,8);be(p+180,r->issued_at,8);be(p+188,r->expires_at,8);be(p+196,r->approved,4);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t length=sizeof(der);assert(ctx&&EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)==1&&EVP_DigestSign(ctx,der,&length,data,sizeof(data))==1);EVP_MD_CTX_free(ctx);
    const unsigned char *position=der;ECDSA_SIG *signature=d2i_ECDSA_SIG(NULL,&position,(long)length);assert(signature);const BIGNUM *x,*y;ECDSA_SIG_get0(signature,&x,&y);BIGNUM *order=NULL,*half=NULL,*low=BN_dup(y);assert(BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));half=BN_dup(order);assert(low&&half&&BN_rshift1(half,half));if(BN_cmp(low,half)>0)assert(BN_sub(low,order,low));assert(BN_bn2binpad(x,r->signature,32)==32&&BN_bn2binpad(low,r->signature+32,32)==32);BN_free(low);BN_free(half);BN_free(order);ECDSA_SIG_free(signature);
}

struct state {uint64_t now;unsigned clocks,currents;int revoke,advance,rollback,used,refuse,mutate;struct imortal_receiver_message *original;};
static int clock_port(uint64_t *now,void *v){struct state *s=v;s->clocks++;*now=s->now;if(s->clocks>1){if(s->advance)*now=1011;if(s->rollback)*now=1000;}if(s->mutate)s->original->account[0]^=1;return 1;}
static int current_port(struct imortal_provider_authority a,struct imortal_receiver_message m,void *v){struct state *s=v;assert(a.role==1||a.role==2);assert(m.account[0]==3);s->currents++;return !s->revoke||s->currents!=(unsigned)s->revoke;}
static int consume_port(struct imortal_receiver_message m,uint64_t expires,void *v){struct state *s=v;assert(m.account[0]==3&&expires==1010);if(s->used||s->refuse)return 0;s->used=1;return 1;}
static int verify(struct imortal_receiver_message_attempt *attempt,struct imortal_provider_authority a[2],struct imortal_receiver_message *m,struct imortal_provider_receipt receipts[2],struct state *s){return imortal_receiver_message_verify(attempt,a,m,receipts,clock_port,current_port,consume_port,s);}
int main(void){
 struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));
 struct imortal_receiver_message base={.started_at=1000};
 memset(base.workload,1,32);memset(base.peer_digest,2,32);memset(base.account,3,32);memset(base.session,4,32);memset(base.frame_sha256,5,32);memset(base.nonce,6,32);memset(base.request_id,7,16);memset(base.role_bindings[0],8,32);memset(base.role_bindings[1],9,32);
 struct imortal_provider_request requests[2];assert(imortal_receiver_message_requests(&base,requests));
 const char *expected[]={EXPECTED_ROLE1,EXPECTED_ROLE2};
 for(unsigned role=0;role<2;role++){char hex[65];for(unsigned j=0;j<32;j++)assert(snprintf(hex+j*2,3,"%02x",requests[role].channel_digest[j])==2);assert(!strcmp(hex,expected[role]));}
 EVP_PKEY *keys[2];struct imortal_provider_authority profiles[2]={{0}};struct imortal_provider_receipt receipts[2]={{0}};
 for(unsigned i=0;i<2;i++){
  keys[i]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(keys[i]);profiles[i].role=i+1;profiles[i].version=7;unsigned char *at=profiles[i].public_key_der;int length=i2d_PUBKEY(keys[i],&at);assert(length>0&&length<=128);profiles[i].public_key_length=(size_t)length;assert(SHA256(profiles[i].public_key_der,(size_t)length,profiles[i].fingerprint));
  receipts[i].approved=1;receipts[i].issued_at=1000;receipts[i].expires_at=1010;sign_fixture(keys[i],profiles[i],requests[i],&receipts[i]);
 }
 struct state before={.now=1001};struct imortal_receiver_message_attempt initial={0};assert(!verify(&initial,profiles,&base,receipts,&before));assert(initial.used&&!initial.verified);assert(!imortal_runtime_guard_init());
 for(unsigned test=0;test<47;test++){
  struct imortal_receiver_message m=base;struct imortal_provider_authority a[2]={profiles[0],profiles[1]};struct imortal_provider_receipt r[2]={receipts[0],receipts[1]};struct imortal_receiver_message_attempt attempt={0};struct state s={.now=1001,.original=&m};
  switch(test){
   case 0:break;
   case 1:m.workload[0]^=1;break;case 2:m.peer_digest[0]^=1;break;case 3:m.account[1]^=1;break;case 4:m.session[0]^=1;break;case 5:m.frame_sha256[0]^=1;break;case 6:m.request_id[0]^=1;break;case 7:m.nonce[0]^=1;break;
   case 8:m.role_bindings[0][0]^=1;break;case 9:m.role_bindings[1][0]^=1;break;case 10:m.started_at++;break;
   case 11:memset(m.peer_digest,0,32);break;case 12:memset(m.frame_sha256,0,32);break;
   case 13:r[0].signature[0]^=1;break;case 14:a[0].fingerprint[0]^=1;break;case 15:r[0].expires_at=1001;break;
   case 16:s.now=999;break;case 17:s.now=1010;break;
   case 18:a[1]=a[0];a[1].role=2;sign_fixture(keys[0],a[1],requests[1],&r[1]);break;
   case 19:memset(r[0].signature+32,255,32);break;
   case 20:s.revoke=1;break;case 21:s.revoke=4;break;case 22:s.revoke=6;break;case 23:s.advance=1;break;case 24:s.rollback=1;break;case 25:s.refuse=1;break;
   case 32:attempt.used=1;break;case 33:s.mutate=1;break;
   case 34:{struct imortal_provider_request startup=requests[0];memset(startup.channel_digest,11,32);sign_fixture(keys[0],a[0],startup,&r[0]);break;}
   case 35:r[0].approved=0;break;case 36:a[0].role=2;break;case 37:a[0].version++;break;
   case 38:memset(m.request_id,0,16);break;case 39:memcpy(m.role_bindings[1],m.role_bindings[0],32);break;
   case 40:memset(m.nonce,0,32);break;case 41:a[0].public_key_der[a[0].public_key_length++]=0;break;case 42:memset(m.account,0,32);break;case 43:a[0].version=UINT64_MAX;break;case 44:m.started_at=UINT64_MAX;break;case 45:r[0].expires_at=1016;break;case 46:r[0].issued_at=1002;break;
  }
  int result=imortal_receiver_message_verify(&attempt,test==29?NULL:a,test==30?NULL:&m,test==31?NULL:r,test==27?NULL:clock_port,test==26?NULL:current_port,test==28?NULL:consume_port,&s);
  int accepted=test==0||test==33;assert(result==accepted);assert(attempt.used&&attempt.verified==(unsigned)accepted);
  if(accepted){struct imortal_receiver_message_attempt replay={0};s.mutate=0;m=base;assert(!verify(&replay,a,&m,r,&s));}
  struct imortal_receiver_message_attempt saved=attempt;assert(!verify(&attempt,a,&m,r,&s));assert(!memcmp(&saved,&attempt,sizeof(saved)));
 }
 for(unsigned i=0;i<2;i++)EVP_PKEY_free(keys[i]);
 puts("48 receiver-message verification scenarios passed");return 0;
}
