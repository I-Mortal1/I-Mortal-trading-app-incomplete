#include "provider_admission.h"
#include "runtime_guard.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <string.h>
static int nonzero(const unsigned char value[32]){unsigned char seen=0;for(unsigned i=0;i<32;i++)seen|=value[i];return seen!=0;}
static void put(unsigned char *out,uint64_t value,unsigned bytes){for(unsigned i=0;i<bytes;i++)out[bytes-i-1]=(unsigned char)(value>>(8*i));}
static EVP_PKEY *public_key(const struct imortal_provider_authority *profile,OSSL_LIB_CTX *library){
    if(!profile->version||profile->version>INT64_MAX||!profile->public_key_length||profile->public_key_length>128)return NULL;
    const unsigned char *position=profile->public_key_der;
    EVP_PKEY *key=d2i_PUBKEY_ex(NULL,&position,(long)profile->public_key_length,library,"provider=default");
    unsigned char encoded[128],hash[32],*write=encoded;char group[80];size_t length=0;
    if(!key||position!=profile->public_key_der+profile->public_key_length||!EVP_PKEY_is_a(key,"EC")||EVP_PKEY_get_utf8_string_param(key,"group",group,sizeof(group),&length)!=1||strcmp(group,"prime256v1")||i2d_PUBKEY(key,NULL)!=(int)profile->public_key_length||i2d_PUBKEY(key,&write)!=(int)profile->public_key_length||memcmp(encoded,profile->public_key_der,profile->public_key_length)||!SHA256(encoded,profile->public_key_length,hash)||memcmp(hash,profile->fingerprint,32)){
        EVP_PKEY_free(key);return NULL;
    }
    return key;
}
static int signature_ok(const struct imortal_provider_authority *profile,const struct imortal_provider_request *request,const struct imortal_provider_receipt *receipt,EVP_PKEY *key,OSSL_LIB_CTX *library){
    static const unsigned char domain[]="I-MORTAL:PROVIDER-ADMISSION:V1";
    unsigned char message[256],encoded[80];size_t offset=sizeof(domain);
    memcpy(message,domain,offset);put(message+offset,request->role,4);offset+=4;
    put(message+offset,profile->version,8);offset+=8;
    const unsigned char *values[]={profile->fingerprint,request->workload,request->role_binding,request->channel_digest,request->nonce};
    for(unsigned i=0;i<5;i++){memcpy(message+offset,values[i],32);offset+=32;}
    put(message+offset,request->started_at,8);offset+=8;put(message+offset,receipt->issued_at,8);offset+=8;put(message+offset,receipt->expires_at,8);offset+=8;put(message+offset,receipt->approved,4);offset+=4;
    BIGNUM *r=BN_bin2bn(receipt->signature,32,NULL),*s=BN_bin2bn(receipt->signature+32,32,NULL),*order=NULL,*half=NULL;
    ECDSA_SIG *signature=NULL;EVP_MD_CTX *verify=NULL;int result=0;
    if(!r||!s||!BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")||(half=BN_dup(order))==NULL||!BN_rshift1(half,half)||BN_is_zero(r)||BN_is_zero(s)||BN_cmp(r,order)>=0||BN_cmp(s,half)>0)goto done;
    signature=ECDSA_SIG_new();if(!signature||ECDSA_SIG_set0(signature,r,s)!=1)goto done;r=NULL;s=NULL;
    int length=i2d_ECDSA_SIG(signature,NULL);unsigned char *position=encoded;
    if(length<=0||length>(int)sizeof(encoded)||i2d_ECDSA_SIG(signature,&position)!=length||(verify=EVP_MD_CTX_new())==NULL||EVP_DigestVerifyInit_ex(verify,NULL,"SHA256",library,"provider=default",key,NULL)!=1||EVP_DigestVerify(verify,encoded,(size_t)length,message,offset)!=1)goto done;
    result=1;
done:BN_free(r);BN_free(s);BN_free(order);BN_free(half);ECDSA_SIG_free(signature);EVP_MD_CTX_free(verify);return result;
}
static int fresh(uint64_t now,uint64_t previous,const struct imortal_provider_request requests[2],const struct imortal_provider_receipt receipts[2]){
    if(now<previous)return 0;
    for(unsigned i=0;i<2;i++)if(now<requests[i].started_at||now-requests[i].started_at>=15||receipts[i].issued_at>now||now>=receipts[i].expires_at)return 0;
    return 1;
}
int imortal_provider_admission_verify(const struct imortal_provider_authority input_profiles[2],const struct imortal_provider_request input_requests[2],const struct imortal_provider_receipt input_receipts[2],imortal_provider_clock clock,imortal_provider_current current,imortal_provider_consume consume,void *context){
    if(!input_profiles||!input_requests||!input_receipts||!clock||!current||!consume||imortal_runtime_guard_check())return 0;
    const struct imortal_provider_authority profiles[2]={input_profiles[0],input_profiles[1]};
    const struct imortal_provider_request requests[2]={input_requests[0],input_requests[1]};
    const struct imortal_provider_receipt receipts[2]={input_receipts[0],input_receipts[1]};
    for(unsigned i=0;i<2;i++)if(profiles[i].role!=i+1||requests[i].role!=i+1||requests[i].started_at>INT64_MAX-15||!nonzero(requests[i].workload)||!nonzero(requests[i].role_binding)||!nonzero(requests[i].channel_digest)||!nonzero(requests[i].nonce)||receipts[i].approved!=1||receipts[i].issued_at<requests[i].started_at||receipts[i].issued_at>INT64_MAX-15||receipts[i].expires_at<=receipts[i].issued_at||receipts[i].expires_at>receipts[i].issued_at+15)return 0;
    if(memcmp(requests[0].nonce,requests[1].nonce,32)||memcmp(requests[0].workload,requests[1].workload,32)||requests[0].started_at!=requests[1].started_at||!memcmp(requests[0].role_binding,requests[1].role_binding,32)||!memcmp(requests[0].channel_digest,requests[1].channel_digest,32))return 0;
    uint64_t now=0,after=0;if(clock(&now,context)!=1||!fresh(now,now,requests,receipts))return 0;
    for(unsigned i=0;i<2;i++)if(current(profiles[i],requests[i],context)!=1)return 0;
    if(imortal_runtime_guard_check()||clock(&after,context)!=1||!fresh(after,now,requests,receipts))return 0;
    now=after;
    int result=0;OSSL_LIB_CTX *library=OSSL_LIB_CTX_new();OSSL_PROVIDER *provider=NULL;EVP_PKEY *keys[2]={NULL,NULL};
    if(!library||(provider=OSSL_PROVIDER_load(library,"default"))==NULL)goto done;
    for(unsigned i=0;i<2;i++)if((keys[i]=public_key(&profiles[i],library))==NULL)goto done;
    if(EVP_PKEY_eq(keys[0],keys[1])!=0)goto done;
    for(unsigned i=0;i<2;i++)if(!signature_ok(&profiles[i],&requests[i],&receipts[i],keys[i],library))goto done;
    for(unsigned i=0;i<2;i++)if(current(profiles[i],requests[i],context)!=1)goto done;
    if(imortal_runtime_guard_check()||clock(&after,context)!=1||!fresh(after,now,requests,receipts))goto done;
    now=after;
    uint64_t expires=receipts[0].expires_at<receipts[1].expires_at?receipts[0].expires_at:receipts[1].expires_at;
    if(consume(requests[0],requests[1],expires,context)!=1)goto done;
    for(unsigned i=0;i<2;i++)if(current(profiles[i],requests[i],context)!=1)goto done;
    if(imortal_runtime_guard_check()||clock(&after,context)!=1||!fresh(after,now,requests,receipts))goto done;
    result=1;
done:EVP_PKEY_free(keys[0]);EVP_PKEY_free(keys[1]);if(provider)OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(library);ERR_clear_error();return result;
}
