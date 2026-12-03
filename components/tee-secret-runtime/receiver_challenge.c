#include "receiver_exchange.h"
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <string.h>
static void put(uint8_t *p,uint64_t value,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(uint8_t)(value>>(8*i));}
static EVP_PKEY *key(const struct imortal_provider_authority *a,OSSL_LIB_CTX *library){
 if(!a->version||a->version>INT64_MAX||!a->public_key_length||a->public_key_length>128)return NULL;
 const uint8_t *cursor=a->public_key_der;EVP_PKEY *public=d2i_PUBKEY_ex(NULL,&cursor,(long)a->public_key_length,library,"provider=default");
 uint8_t canonical[128],hash[32],*out=canonical;char group[80];size_t length=0;
 if(!public||cursor!=a->public_key_der+a->public_key_length||!EVP_PKEY_is_a(public,"EC")||
  EVP_PKEY_get_utf8_string_param(public,"group",group,sizeof(group),&length)!=1||strcmp(group,"prime256v1")||
  i2d_PUBKEY(public,NULL)!=(int)a->public_key_length||i2d_PUBKEY(public,&out)!=(int)a->public_key_length||
  memcmp(canonical,a->public_key_der,a->public_key_length)||!SHA256(canonical,a->public_key_length,hash)||memcmp(hash,a->fingerprint,32)){
  EVP_PKEY_free(public);return NULL;
 }
 return public;
}
int imortal_receiver_challenge_encode(const struct imortal_provider_authority input[2],
 const struct imortal_receiver_message *message,uint8_t output[IMORTAL_RECEIVER_CHALLENGE_SIZE]){
 if(!output)return 0;
 if(!input||!message){memset(output,0,IMORTAL_RECEIVER_CHALLENGE_SIZE);return 0;}
 const struct imortal_provider_authority profiles[2]={input[0],input[1]};const struct imortal_receiver_message m=*message;
 memset(output,0,IMORTAL_RECEIVER_CHALLENGE_SIZE);struct imortal_provider_request requests[2];
 if(profiles[0].role!=1||profiles[1].role!=2||!imortal_receiver_message_requests(&m,requests))return 0;
 OSSL_LIB_CTX *library=OSSL_LIB_CTX_new();OSSL_PROVIDER *provider=NULL;EVP_PKEY *keys[2]={NULL,NULL};int valid=0;
 if(!library||(provider=OSSL_PROVIDER_load(library,"default"))==NULL)goto done;
 for(unsigned i=0;i<2;i++)if((keys[i]=key(&profiles[i],library))==NULL)goto done;
 if(EVP_PKEY_eq(keys[0],keys[1])!=0)goto done;
 uint8_t packet[IMORTAL_RECEIVER_CHALLENGE_SIZE];memcpy(packet,"IMMC0001",8);put(packet+8,m.started_at,8);size_t offset=16;
 const uint8_t *fields[]={m.workload,m.peer_digest,m.account,m.session,m.frame_sha256,m.nonce};
 for(unsigned i=0;i<6;i++){memcpy(packet+offset,fields[i],32);offset+=32;}
 memcpy(packet+offset,m.request_id,16);offset+=16;
 for(unsigned i=0;i<2;i++){memcpy(packet+offset,m.role_bindings[i],32);offset+=32;}
 for(unsigned i=0;i<2;i++){
  uint8_t *record=packet+offset;memcpy(record,"IMPAQ001",8);put(record+8,i+1,4);put(record+12,profiles[i].version,8);
  memcpy(record+20,profiles[i].fingerprint,32);memcpy(record+52,requests[i].workload,32);memcpy(record+84,requests[i].role_binding,32);
  memcpy(record+116,requests[i].channel_digest,32);memcpy(record+148,requests[i].nonce,32);put(record+180,requests[i].started_at,8);offset+=188;
 }
 if(offset!=sizeof(packet))goto done;
 memcpy(output,packet,sizeof(packet));valid=1;
done:EVP_PKEY_free(keys[0]);EVP_PKEY_free(keys[1]);if(provider)OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(library);return valid;
}
