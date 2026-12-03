#include "staged_receipt_v1.h"
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <openssl/err.h>
#include <string.h>
static uint64_t number(const uint8_t *p){uint64_t n=0;for(unsigned i=0;i<8;i++)n=n<<8|p[i];return n;}
int imortal_staged_receipt_v1_verify(const struct imortal_staged_receipt_profile_v1 *input,const struct imortal_staged_admission_claim_v1 *claim,const uint8_t *wire,size_t size,uint64_t now){
 if(!input||!claim||!wire||size!=160||!now||now>INT64_MAX)return 0;
 const struct imortal_staged_receipt_profile_v1 profile=*input;
 const struct imortal_staged_admission_claim_v1 c=*claim;uint8_t receipt[160],digest[32],fingerprint[32];memcpy(receipt,wire,160);
 if(!profile.epoch||profile.epoch>INT64_MAX||c.epoch!=profile.epoch||!imortal_staged_admission_claim_v1_digest(&c,digest)||memcmp(receipt,"IMSR0001",8)||number(receipt+8)!=profile.epoch||memcmp(receipt+16,digest,32)||!SHA256(profile.public_key_der,91,fingerprint)||memcmp(fingerprint,profile.fingerprint,32)||memcmp(receipt+48,fingerprint,32))return 0;
 uint64_t issued=number(receipt+80),expires=number(receipt+88);
 if(now<c.started_at||now>=c.expires_at||issued<c.started_at||issued>now||expires<=issued||expires>c.expires_at||now>=expires)return 0;
 OSSL_LIB_CTX *lib=OSSL_LIB_CTX_new();OSSL_PROVIDER *provider=NULL;EVP_PKEY *key=NULL;EVP_PKEY_CTX *check=NULL;EVP_MD_CTX *verify=NULL;ECDSA_SIG *sig=NULL;BIGNUM *r=NULL,*s=NULL,*order=NULL,*half=NULL;int result=0;
 if(!lib||(provider=OSSL_PROVIDER_load(lib,"default"))==NULL)goto done;
 const uint8_t *pos=profile.public_key_der;uint8_t encoded[91],*write=encoded;char group[80];size_t length=0;
 key=d2i_PUBKEY_ex(NULL,&pos,91,lib,"provider=default");
 if(!key||pos!=profile.public_key_der+91||!EVP_PKEY_is_a(key,"EC")||EVP_PKEY_get_utf8_string_param(key,"group",group,sizeof(group),&length)!=1||strcmp(group,"prime256v1")||i2d_PUBKEY(key,NULL)!=91||i2d_PUBKEY(key,&write)!=91||memcmp(encoded,profile.public_key_der,91))goto done;
 check=EVP_PKEY_CTX_new_from_pkey(lib,key,"provider=default");if(!check||EVP_PKEY_public_check(check)!=1)goto done;
 r=BN_bin2bn(receipt+96,32,NULL);s=BN_bin2bn(receipt+128,32,NULL);
 if(!r||!s||!BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")||!(half=BN_dup(order))||!BN_rshift1(half,half)||BN_is_zero(r)||BN_is_zero(s)||BN_cmp(r,order)>=0||BN_cmp(s,half)>0)goto done;
 sig=ECDSA_SIG_new();if(!sig||ECDSA_SIG_set0(sig,r,s)!=1)goto done;r=NULL;s=NULL;
 uint8_t signature[80],*out=signature;int n=i2d_ECDSA_SIG(sig,NULL);if(n<=0||n>80||i2d_ECDSA_SIG(sig,&out)!=n)goto done;
 static const char domain[]="I_MORTAL:STAGED-RECEIVER-RECEIPT:V1";uint8_t message[sizeof(domain)+96];memcpy(message,domain,sizeof(domain));memcpy(message+sizeof(domain),receipt,96);
 verify=EVP_MD_CTX_new();if(!verify||EVP_DigestVerifyInit_ex(verify,NULL,"SHA256",lib,"provider=default",key,NULL)!=1||EVP_DigestVerify(verify,signature,(size_t)n,message,sizeof(message))!=1)goto done;
 result=1;
done:BN_free(r);BN_free(s);BN_free(order);BN_free(half);ECDSA_SIG_free(sig);EVP_MD_CTX_free(verify);EVP_PKEY_CTX_free(check);EVP_PKEY_free(key);if(provider)OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(lib);ERR_clear_error();return result;
}
