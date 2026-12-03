#define _GNU_SOURCE
#include "control_approval.h"
#include "control_terminal_output.h"
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <openssl/err.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static int approval_buffers_disjoint(const void *const *buffers,const size_t *sizes,unsigned count){
 for(unsigned i=0;i<count;i++)for(unsigned j=i+1;j<count;j++)
  if(buffers[i]&&buffers[j]&&!imortal_control_buffers_disjoint(buffers[i],sizes[i],buffers[j],sizes[j]))return 0;
 return 1;
}
static int nonzero(const uint8_t *p,size_t n){unsigned v=0;for(size_t i=0;i<n;i++)v|=p[i];return v!=0;}
static uint64_t number(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=v<<8|p[i];return v;}
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(v>>(8*i));}
struct key {OSSL_LIB_CTX *library;OSSL_PROVIDER *provider;EVP_PKEY *public_key;};
static void key_close(struct key *k){EVP_PKEY_free(k->public_key);if(k->provider)OSSL_PROVIDER_unload(k->provider);OSSL_LIB_CTX_free(k->library);*k=(struct key){0};ERR_clear_error();}
static int key_open(const struct imortal_control_approval_profile *p,struct key *k){
 uint8_t fingerprint[32],encoded[91];char group[80];size_t n=0;const uint8_t *position=p->public_key_der;uint8_t *write=encoded;EVP_PKEY_CTX *check=NULL;int valid=0;
 if(!SHA256(p->public_key_der,91,fingerprint)||memcmp(fingerprint,p->authority_sha256,32)||!nonzero(p->channel_key_sha256,32)||!memcmp(p->authority_sha256,p->channel_key_sha256,32))goto done;
 k->library=OSSL_LIB_CTX_new();if(!k->library||(k->provider=OSSL_PROVIDER_load(k->library,"default"))==NULL)goto done;
 k->public_key=d2i_PUBKEY_ex(NULL,&position,91,k->library,"provider=default");
 if(!k->public_key||position!=p->public_key_der+91||!EVP_PKEY_is_a(k->public_key,"EC")||EVP_PKEY_get_utf8_string_param(k->public_key,"group",group,sizeof(group),&n)!=1||strcmp(group,"prime256v1")||i2d_PUBKEY(k->public_key,NULL)!=91||i2d_PUBKEY(k->public_key,&write)!=91||memcmp(encoded,p->public_key_der,91))goto done;
 check=EVP_PKEY_CTX_new_from_pkey(k->library,k->public_key,"provider=default");if(!check||EVP_PKEY_public_check(check)!=1)goto done;
 valid=1;
done:EVP_PKEY_CTX_free(check);if(!valid)key_close(k);return valid;
}
static int profile(const struct imortal_control_approval_profile *p){
 if(!p->epoch||p->epoch>=((uint64_t)1<<63)||!p->actor_pid||p->actor_pid>INT_MAX||!p->creator_pid||p->creator_pid>INT_MAX||p->actor_pid==p->creator_pid||!p->actor_uid||!p->creator_uid||!nonzero(p->channel_binding_sha256,32))return 0;
 struct key key={0};int result=key_open(p,&key);key_close(&key);return result;
}
static int matches(const struct imortal_control_approval_profile *p,const uint8_t r[132]){
 return !memcmp(r,"IMHCQ001",8)&&number(r+8,8)==p->epoch&&number(r+16,4)>=1&&number(r+16,4)<=3&&!memcmp(r+20,p->channel_binding_sha256,32)&&number(r+52,4)==p->actor_pid&&number(r+56,4)==p->actor_uid&&number(r+60,4)==p->creator_pid&&number(r+64,4)==p->creator_uid&&nonzero(r+68,32)&&nonzero(r+100,32);
}
int imortal_control_approval_request(const struct imortal_control_approval_profile *p,unsigned operation,const uint8_t digest[32],const uint8_t nonce[32],uint8_t out[132]){
 if(!out)return 0;
 const void *buffers[4]={p,digest,nonce,out};
 const size_t sizes[4]={sizeof(*p),32,32,132};
 if(!approval_buffers_disjoint(buffers,sizes,4))return 0;
 memset(out,0,132);if(!p||!digest||!nonce||operation<1||operation>3||!nonzero(digest,32)||!nonzero(nonce,32)||!profile(p))return 0;
 memcpy(out,"IMHCQ001",8);put(out+8,p->epoch,8);put(out+16,operation,4);memcpy(out+20,p->channel_binding_sha256,32);put(out+52,p->actor_pid,4);put(out+56,p->actor_uid,4);put(out+60,p->creator_pid,4);put(out+64,p->creator_uid,4);memcpy(out+68,digest,32);memcpy(out+100,nonce,32);return 1;
}
static int owner(struct imortal_control_approval *s){return s&&s->used&&s->owner==getpid()&&s->thread==(pid_t)syscall(SYS_gettid)&&geteuid()!=0&&getuid()==geteuid()&&getgid()==getegid();}
static int budget(struct timespec started,struct timespec *last){
 struct timespec now;if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<last->tv_sec||(now.tv_sec==last->tv_sec&&now.tv_nsec<last->tv_nsec))return 0;
 time_t seconds=now.tv_sec-started.tv_sec;long nanos=now.tv_nsec-started.tv_nsec;if(nanos<0){seconds--;nanos+=1000000000;}
 if(seconds<0||seconds>5||(uint64_t)seconds*1000+(unsigned long)nanos/1000000>=5000)return 0;
 *last=now;return 1;
}
static int admitted(struct imortal_control_approval_profile p,const uint8_t r[132],imortal_control_approval_current current,void *context){uint8_t copy[132];memcpy(copy,r,132);return current(p,copy,context)==1&&!memcmp(copy,r,132);}
int imortal_control_approval_begin(struct imortal_control_approval *s,const struct imortal_control_approval_profile *p,const uint8_t *r,size_t size,imortal_control_approval_clock clock,imortal_control_approval_current current,void *context){
 if(!s)return 0;
 const void *buffers[3]={s,p,r};
 const size_t sizes[3]={sizeof(*s),sizeof(*p),size};
 if(!approval_buffers_disjoint(buffers,sizes,3))return 0;
 if(s->used){s->finished=1;return 0;}
 s->used=1;s->busy=1;s->finished=I_MORTAL_CONTROL_STAGING;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(!owner(s)||!p||!r||size!=132||!clock||!current||clock_gettime(CLOCK_MONOTONIC,&s->started))goto denied;
 s->last=s->started;const struct imortal_control_approval_profile copy=*p;uint8_t request[132];memcpy(request,r,132);uint64_t before=0,after=0;
 if(!profile(&copy)||!matches(&copy,request)||clock(&before,context)!=1||s->finished!=I_MORTAL_CONTROL_STAGING||!before||before>253402300799000ULL||!budget(s->started,&s->last)||!admitted(copy,request,current,context)||s->finished!=I_MORTAL_CONTROL_STAGING||clock(&after,context)!=1||s->finished!=I_MORTAL_CONTROL_STAGING||after<before||after-before>5000||after>253402300799000ULL||!budget(s->started,&s->last))goto denied;
 s->profile=copy;memcpy(s->request,request,132);s->started_ms=before;s->last_ms=after;s->clock=clock;s->current=current;s->context=context;s->finished=0;s->busy=0;return 1;
denied:s->finished=I_MORTAL_CONTROL_RETIRED;s->busy=0;return 0;
}
static int signature(const struct imortal_control_approval_profile *p,const uint8_t packet[120]){
 struct key key={0};BIGNUM *r=NULL,*s=NULL,*order=NULL,*half=NULL;ECDSA_SIG *sig=NULL;EVP_MD_CTX *verify=NULL;int valid=0;
 uint8_t der[80];static const char domain[]="I-MORTAL:NATIVE-CONTROL-HOST-APPROVAL:V1";uint8_t signed_bytes[sizeof(domain)+56];
 if(!key_open(p,&key))goto done;
 r=BN_bin2bn(packet+56,32,NULL);s=BN_bin2bn(packet+88,32,NULL);
 if(!r||!s||!BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")||(half=BN_dup(order))==NULL||!BN_rshift1(half,half)||BN_is_zero(r)||BN_is_zero(s)||BN_cmp(r,order)>=0||BN_cmp(s,half)>0)goto done;
 sig=ECDSA_SIG_new();if(!sig||ECDSA_SIG_set0(sig,r,s)!=1)goto done;r=NULL;s=NULL;
 int n=i2d_ECDSA_SIG(sig,NULL);uint8_t *write=der;if(n<1||n>80||i2d_ECDSA_SIG(sig,&write)!=n)goto done;
 memcpy(signed_bytes,domain,sizeof(domain));memcpy(signed_bytes+sizeof(domain),packet,56);verify=EVP_MD_CTX_new();
 if(!verify||EVP_DigestVerifyInit_ex(verify,NULL,"SHA256",key.library,"provider=default",key.public_key,NULL)!=1||EVP_DigestVerify(verify,der,(size_t)n,signed_bytes,sizeof(signed_bytes))!=1)goto done;
 valid=1;
done:BN_free(r);BN_free(s);BN_free(order);BN_free(half);ECDSA_SIG_free(sig);EVP_MD_CTX_free(verify);key_close(&key);return valid;
}
int imortal_control_approval_verify(struct imortal_control_approval *s,const uint8_t *wire,size_t size,uint64_t *expires_ms){
 if(wire&&expires_ms&&!imortal_control_buffers_disjoint(wire,size,expires_ms,sizeof(*expires_ms))){if(s){s->used=1;s->finished=1;}return 0;}
 if(!imortal_control_terminal_output(s,sizeof(*s),s?&s->used:NULL,s?&s->finished:NULL,expires_ms,sizeof(*expires_ms)))return 0;
 if(wire&&!imortal_control_buffers_disjoint(s,sizeof(*s),wire,size)){s->used=1;s->finished=1;return 0;}
 if(!owner(s)||s->busy){s->finished=1;return 0;}
 s->busy=1;s->finished=I_MORTAL_CONTROL_VERIFYING;int valid=0;uint8_t packet[120],hash[32];const struct imortal_control_approval_profile p=s->profile;uint8_t request[132];memcpy(request,s->request,132);struct timespec last=s->last;
 imortal_control_approval_clock clock=s->clock;imortal_control_approval_current current=s->current;void *context=s->context;uint64_t before=0,after=0,start=s->started_ms,previous=s->last_ms;struct timespec started=s->started;
 if(!wire||size!=120||!expires_ms||!clock||!current||!budget(started,&last))goto done;
 memcpy(packet,wire,120);
 if(memcmp(packet,"IMHCR001",8)||!SHA256(request,132,hash)||memcmp(hash,packet+8,32)||!matches(&p,request))goto done;
 uint64_t issued=number(packet+40,8),expires=number(packet+48,8);
 if(!issued||expires<=issued||expires-issued>15||expires>253402300799ULL||clock(&before,context)!=1||s->finished!=I_MORTAL_CONTROL_VERIFYING||before<previous||before>253402300799000ULL||before-start>5000||!admitted(p,request,current,context)||s->finished!=I_MORTAL_CONTROL_VERIFYING||!budget(started,&last)||!signature(&p,packet)||!admitted(p,request,current,context)||s->finished!=I_MORTAL_CONTROL_VERIFYING||clock(&after,context)!=1||s->finished!=I_MORTAL_CONTROL_VERIFYING||after<before||after-start>5000||after<issued*1000||after>=expires*1000||after-issued*1000>5000||!budget(started,&last))goto done;
 *expires_ms=expires*1000;valid=1;
done:s->finished=1;s->busy=0;return valid;
}
