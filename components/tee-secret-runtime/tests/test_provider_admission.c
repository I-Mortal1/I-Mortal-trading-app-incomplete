/* Synthetic in-memory signing fixtures only. Never included in release archive. */
#include "../provider_admission.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
struct state { uint64_t now; unsigned current_calls,clock_calls; int revoke,advance,rollback,used,refuse; };
static int clock_port(uint64_t *now,void *v){struct state *s=v;s->clock_calls++;*now=s->now;if(s->clock_calls>1){if(s->advance)*now=1011;if(s->rollback)*now=1000;}return 1;}
static int current_port(struct imortal_provider_authority a,struct imortal_provider_request q,void *v){struct state *s=v;assert(a.role==q.role);s->current_calls++;return !s->revoke||s->current_calls!=(unsigned)s->revoke;}
static int consume_port(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t expires,void *v){struct state *s=v;assert(a.role==1&&b.role==2&&expires==1010);if(s->used||s->refuse)return 0;s->used=1;return 1;}
static void be(unsigned char *p,uint64_t n,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(unsigned char)(n>>(8*i));}
static void sign_fixture(EVP_PKEY *key,struct imortal_provider_authority a,struct imortal_provider_request q,struct imortal_provider_receipt *r){
    /* Independent fixed-offset encoding, including the domain's terminating NUL. */
    static const unsigned char domain[]="I-MORTAL:PROVIDER-ADMISSION:V1";
    unsigned char data[sizeof(domain)+200],der[80];memcpy(data,domain,sizeof(domain));unsigned char *p=data+sizeof(domain);
    be(p,q.role,4);be(p+4,a.version,8);memcpy(p+12,a.fingerprint,32);memcpy(p+44,q.workload,32);memcpy(p+76,q.role_binding,32);memcpy(p+108,q.channel_digest,32);memcpy(p+140,q.nonce,32);be(p+172,q.started_at,8);be(p+180,r->issued_at,8);be(p+188,r->expires_at,8);be(p+196,r->approved,4);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t length=sizeof(der);assert(ctx&&EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)==1&&EVP_DigestSign(ctx,der,&length,data,sizeof(data))==1);EVP_MD_CTX_free(ctx);
    const unsigned char *position=der;ECDSA_SIG *signature=d2i_ECDSA_SIG(NULL,&position,(long)length);assert(signature);const BIGNUM *x,*y;ECDSA_SIG_get0(signature,&x,&y);BIGNUM *order=NULL,*half=NULL,*low=BN_dup(y);assert(BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));half=BN_dup(order);assert(low&&half&&BN_rshift1(half,half));if(BN_cmp(low,half)>0)assert(BN_sub(low,order,low));assert(BN_bn2binpad(x,r->signature,32)==32&&BN_bn2binpad(low,r->signature+32,32)==32);BN_free(low);BN_free(half);BN_free(order);ECDSA_SIG_free(signature);
}
static int verify(struct imortal_provider_authority a[2],struct imortal_provider_request q[2],struct imortal_provider_receipt r[2],struct state *s){return imortal_provider_admission_verify(a,q,r,clock_port,current_port,consume_port,s);}
int main(void){
    struct rlimit limit={0,0};assert(!setrlimit(RLIMIT_CORE,&limit));
    EVP_PKEY *keys[2];struct imortal_provider_authority base_a[2]={{0}};struct imortal_provider_request base_q[2]={{0}};struct imortal_provider_receipt base_r[2]={{0}};
    for(unsigned i=0;i<2;i++){
        keys[i]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(keys[i]);base_a[i].role=i+1;base_a[i].version=7;unsigned char *p=base_a[i].public_key_der;int length=i2d_PUBKEY(keys[i],&p);assert(length>0&&length<=128);base_a[i].public_key_length=(size_t)length;assert(SHA256(base_a[i].public_key_der,(size_t)length,base_a[i].fingerprint));
        base_q[i].role=i+1;base_q[i].started_at=1000;memset(base_q[i].workload,1,32);memset(base_q[i].role_binding,(int)i+2,32);memset(base_q[i].channel_digest,(int)i+4,32);memset(base_q[i].nonce,6,32);base_r[i].approved=1;base_r[i].issued_at=1000;base_r[i].expires_at=1010;sign_fixture(keys[i],base_a[i],base_q[i],&base_r[i]);
    }
    struct state initial={.now=1001};assert(!verify(base_a,base_q,base_r,&initial));assert(!imortal_runtime_guard_init());
    for(unsigned test=0;test<30;test++){
        struct imortal_provider_authority a[2];struct imortal_provider_request q[2];struct imortal_provider_receipt r[2];memcpy(a,base_a,sizeof(a));memcpy(q,base_q,sizeof(q));memcpy(r,base_r,sizeof(r));struct state s={.now=1001};
        switch(test){
        case 0:break;
        case 1:r[0].signature[0]^=1;break;
        case 2:q[0].channel_digest[0]^=1;break;
        case 3:q[0].nonce[0]^=1;break;
        case 4:q[0].workload[0]^=1;break;
        case 5:q[0].role_binding[0]^=1;break;
        case 6:a[0].version++;break;
        case 7:a[0].fingerprint[0]^=1;break;
        case 8:a[0].public_key_der[a[0].public_key_length++]=0;break;
        case 9:a[0].public_key_length=129;break;
        case 10:a[0].role=2;break;
        case 11:q[1].role=1;break;
        case 12:memcpy(q[1].role_binding,q[0].role_binding,32);break;
        case 13:memcpy(q[1].channel_digest,q[0].channel_digest,32);break;
        case 14:s.now=1010;break;
        case 15:s.now=999;break;
        case 16:r[0].issued_at=1002;break;
        case 17:r[0].issued_at=999;break;
        case 18:r[0].expires_at=1016;break;
        case 19:r[0].approved=0;break;
        case 20:s.revoke=1;break;
        case 21:s.revoke=4;break;
        case 22:s.revoke=6;break;
        case 23:s.advance=1;break;
        case 24:s.rollback=1;break;
        case 25:s.refuse=1;break;
        case 26:a[1]=a[0];a[1].role=2;sign_fixture(keys[0],a[1],q[1],&r[1]);break;
        case 27:memset(r[0].signature+32,255,32);break;
        case 28:memset(q[0].channel_digest,0,32);break;
        case 29:q[1].started_at++;break;
        }
        int accepted=verify(a,q,r,&s);assert(accepted==(test==0));if(test==0)assert(!verify(a,q,r,&s));
    }
    struct state s={.now=1001};assert(!imortal_provider_admission_verify(base_a,base_q,base_r,NULL,current_port,consume_port,&s));assert(!imortal_provider_admission_verify(base_a,base_q,base_r,clock_port,NULL,consume_port,&s));assert(!imortal_provider_admission_verify(base_a,base_q,base_r,clock_port,current_port,NULL,&s));
    for(unsigned i=0;i<2;i++)EVP_PKEY_free(keys[i]);
    puts("35 scenarios passed: guard, valid/replay, 29 rejection cases, three mandatory ports");return 0;
}
