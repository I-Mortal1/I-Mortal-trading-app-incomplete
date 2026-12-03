#include "control_bootstrap.h"
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <string.h>
static uint64_t number(const uint8_t *p,unsigned n){uint64_t out=0;for(unsigned i=0;i<n;i++)out=(out<<8)|p[i];return out;}
static int zero(const uint8_t *p,size_t n){unsigned v=0;for(size_t i=0;i<n;i++)v|=p[i];return v==0;}
static int key(const uint8_t *der){
 const unsigned char *cursor=der;EVP_PKEY *p=d2i_PUBKEY_ex(NULL,&cursor,91,NULL,"provider=default");
 char group[80];size_t n=0;uint8_t canonical[91],*write=canonical;
 int valid=p&&cursor==der+91&&EVP_PKEY_is_a(p,"EC")&&EVP_PKEY_get_utf8_string_param(p,"group",group,sizeof(group),&n)==1&&!strcmp(group,"prime256v1")&&i2d_PUBKEY(p,NULL)==91&&i2d_PUBKEY(p,&write)==91&&!memcmp(der,canonical,91);
 EVP_PKEY_CTX *ctx=valid?EVP_PKEY_CTX_new_from_pkey(NULL,p,"provider=default"):NULL;
 valid=valid&&ctx&&EVP_PKEY_public_check(ctx)==1;EVP_PKEY_CTX_free(ctx);EVP_PKEY_free(p);return valid;
}
static int token(unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-';}
static int version(const char *p){
 const char *markers[]={"projects/","/locations/","/keyRings/","/cryptoKeys/","/cryptoKeyVersions/"};
 for(unsigned i=0;i<5;i++){
  size_t n=strlen(markers[i]);if(strncmp(p,markers[i],n))return 0;p+=n;
  if(i<4){const char *start=p;while(token((unsigned char)*p))p++;if(p==start)return 0;}
 }
 if(*p<'1'||*p>'9')return 0;
 uint64_t value=0;while(*p){if(*p<'0'||*p>'9'||value>((uint64_t)INT64_MAX-(unsigned)(*p-'0'))/10)return 0;value=value*10+(unsigned)(*p++-'0');}return value>0;
}
static int profile(const uint8_t *p,struct imortal_registry_profile *out){
 unsigned length=(unsigned)number(p+96,2);
 if(!key(p)||!zero(p+91,5)||!length||length>511||!zero(p+98+length,512-length)||!zero(p+610,14)||memchr(p+98,0,length))return 0;
 memcpy(out->public_key_der,p,91);out->public_key_length=91;memcpy(out->key_version,p+98,length);return version(out->key_version);
}
int imortal_control_bootstrap_decode(const uint8_t *data,size_t size,struct imortal_control_bootstrap *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));if(!data||size!=2416)return 0;
 uint8_t copy[2416];memcpy(copy,data,sizeof(copy));const uint8_t *p=copy;
 struct imortal_control_bootstrap decoded={0};
 if(memcmp(p,"IMCF0001",8)||number(p+8,4)<250||number(p+8,4)>15000||!zero(p+12,4)||zero(p+16,32))return 0;
 decoded.startup_ms=(unsigned)number(p+8,4);memcpy(decoded.policy_binding,p+16,32);p+=48;
 struct imortal_receiver_result_claim *c=&decoded.claim;c->started_at=number(p,8);c->message.started_at=number(p+8,8);
 memcpy(c->parent_nonce,p+16,32);memcpy(c->channel_binding,p+48,32);memcpy(c->message.workload,p+80,32);memcpy(c->message.peer_digest,p+112,32);memcpy(c->message.account,p+144,32);memcpy(c->message.session,p+176,32);memcpy(c->message.frame_sha256,p+208,32);memcpy(c->message.request_id,p+240,16);memcpy(c->message.nonce,p+256,32);memcpy(c->message.role_bindings[0],p+288,32);memcpy(c->message.role_bindings[1],p+320,32);
 uint8_t encoded[352];if(!imortal_receiver_principal_claim(c,encoded)||memcmp(encoded,p,352))return 0;p+=352;
 for(unsigned i=0;i<5;i++,p+=96){
  struct imortal_receiver_result_channel *channel=&decoded.channels[i];unsigned kind=(unsigned)number(p+4,4);
  if(number(p,4)!=1||!zero(p+80,16)||kind<1||kind>2||((i<2||i==4)&&kind!=2))return 0;
  for(unsigned offset=8;offset<=28;offset+=4)if(!number(p+offset,4)||number(p+offset,4)>INT_MAX)return 0;
  channel->version=1;channel->creator_pid=(pid_t)number(p+8,4);channel->actor_pid=(pid_t)number(p+12,4);channel->creator_uid=(uid_t)number(p+16,4);channel->actor_uid=(uid_t)number(p+20,4);channel->creator_gid=(gid_t)number(p+24,4);channel->actor_gid=(gid_t)number(p+28,4);channel->device=number(p+32,8);channel->inode=number(p+40,8);memcpy(channel->binding,p+48,32);
  if(!channel->device||!channel->inode||zero(channel->binding,32)||((i<2||i==4)&&memcmp(channel->binding,c->channel_binding,32)))return 0;
  for(unsigned j=0;j<i;j++)if(channel->device==decoded.channels[j].device&&channel->inode==decoded.channels[j].inode)return 0;
  if(i==2||i==3)decoded.service_kinds[i-2]=(enum imortal_control_channel_kind)kind;
 }
 for(unsigned i=0;i<2;i++,p+=144){
  struct imortal_provider_authority *authority=&decoded.authorities[i];
  if(number(p,4)!=i+1||!zero(p+4,4)||!number(p+8,8)||number(p+8,8)>INT64_MAX||!zero(p+139,5)||!key(p+48))return 0;
  uint8_t digest[32];if(!SHA256(p+48,91,digest)||memcmp(digest,p+16,32))return 0;
  authority->role=i+1;authority->version=number(p+8,8);authority->public_key_length=91;memcpy(authority->fingerprint,digest,32);memcpy(authority->public_key_der,p+48,91);
 }
 if(!profile(p,&decoded.result)||!profile(p+624,&decoded.principal)||!strcmp(decoded.result.key_version,decoded.principal.key_version))return 0;
 const uint8_t *keys[]={decoded.authorities[0].public_key_der,decoded.authorities[1].public_key_der,decoded.result.public_key_der,decoded.principal.public_key_der};
 for(unsigned i=0;i<4;i++)for(unsigned j=0;j<i;j++)if(!memcmp(keys[i],keys[j],91))return 0;
 *out=decoded;return 1;
}
