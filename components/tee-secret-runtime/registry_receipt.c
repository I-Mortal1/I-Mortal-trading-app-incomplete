#include "registry_receipt.h"
#include "runtime_guard.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
static void hex32(const unsigned char input[32],char output[65]){
    static const char digits[]="0123456789abcdef";
    for(unsigned i=0;i<32;i++){output[2*i]=digits[input[i]>>4];output[2*i+1]=digits[input[i]&15];}output[64]=0;
}
static int nonzero(const unsigned char value[32]){unsigned n=0;for(unsigned i=0;i<32;i++)n|=value[i];return n!=0;}
static int version_ok(const char version[512]){
    size_t n=0;while(n<512&&version[n])n++;
    if(n<10||n==512||memcmp(version,"projects/",9))return 0;
    for(size_t i=0;i<n;i++){
        unsigned char c=(unsigned char)version[i];
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='/'||c=='_'||c=='-'))return 0;
    }
    return strstr(version,"/locations/")&&strstr(version,"/keyRings/")&&
        strstr(version,"/cryptoKeys/")&&strstr(version,"/cryptoKeyVersions/");
}
int imortal_registry_verify(const struct imortal_registry_profile *input_profile,
    const struct imortal_registry_challenge *input_challenge,const struct imortal_registry_receipt *input_receipt,
    imortal_registry_clock clock,imortal_registry_admission admitted,void *context){
    if(!input_profile||!input_challenge||!input_receipt||!clock||!admitted||imortal_runtime_guard_check()!=0)return 0;
    const struct imortal_registry_profile profile=*input_profile;
    const struct imortal_registry_challenge expected=*input_challenge;
    const struct imortal_registry_receipt receipt=*input_receipt;
    const char *action=expected.action==1?"commit":expected.action==2?"current":expected.action==3?"revoke":NULL;
    if(!action||receipt.action!=expected.action||receipt.result!=1||!version_ok(profile.key_version)||
       !profile.public_key_length||profile.public_key_length>sizeof(profile.public_key_der)||
       !nonzero(expected.engine_binding)||!nonzero(expected.nonce)||!nonzero(expected.request_digest)||
       memcmp(receipt.engine_binding,expected.engine_binding,32)||memcmp(receipt.nonce,expected.nonce,32)||
       memcmp(receipt.request_digest,expected.request_digest,32)||expected.started_at>INT64_MAX-15||
       receipt.issued_at>INT64_MAX-15||receipt.expires_at<=receipt.issued_at||receipt.expires_at>receipt.issued_at+15)return 0;
    uint64_t now=0,after=0;
    if(clock(&now,context)!=1||now<expected.started_at||now>=receipt.expires_at||receipt.issued_at>now||
       receipt.issued_at<(expected.started_at>5?expected.started_at-5:0)||admitted(profile,context)!=1)return 0;
    int result=0;OSSL_LIB_CTX *library=OSSL_LIB_CTX_new();OSSL_PROVIDER *provider=NULL;
    EVP_PKEY *key=NULL;EVP_MD_CTX *verify=NULL;ECDSA_SIG *signature=NULL;
    BIGNUM *r=NULL,*s=NULL,*order=NULL,*half=NULL;
    unsigned char payload_hash[32],fingerprint[32],der[128],signature_der[80];
    char engine[65],nonce[65],request[65],key_hash[65],payload_hex[65],payload[1024],domain[1024],group[80];size_t group_length=0;
    if(!library||(provider=OSSL_PROVIDER_load(library,"default"))==NULL)goto done;
    const unsigned char *position=profile.public_key_der;
    key=d2i_PUBKEY_ex(NULL,&position,(long)profile.public_key_length,library,"provider=default");
    if(!key||position!=profile.public_key_der+profile.public_key_length||!EVP_PKEY_is_a(key,"EC")||
       EVP_PKEY_get_utf8_string_param(key,"group",group,sizeof(group),&group_length)!=1||strcmp(group,"prime256v1"))goto done;
    unsigned char *encoded=der;int der_length=i2d_PUBKEY(key,NULL);
    if(der_length<=0||der_length>(int)sizeof(der)||der_length!=(int)profile.public_key_length||
       i2d_PUBKEY(key,&encoded)!=der_length||memcmp(der,profile.public_key_der,(size_t)der_length))goto done;
    r=BN_bin2bn(receipt.signature,32,NULL);s=BN_bin2bn(receipt.signature+32,32,NULL);
    if(!r||!s||!BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")||
       (half=BN_dup(order))==NULL||!BN_rshift1(half,half)||BN_is_zero(r)||BN_is_zero(s)||BN_cmp(r,order)>=0||BN_cmp(s,half)>0)goto done;
    signature=ECDSA_SIG_new();if(!signature||ECDSA_SIG_set0(signature,r,s)!=1)goto done;r=NULL;s=NULL;
    int sig_length=i2d_ECDSA_SIG(signature,NULL);unsigned char *sig_position=signature_der;
    if(sig_length<=0||sig_length>(int)sizeof(signature_der)||i2d_ECDSA_SIG(signature,&sig_position)!=sig_length)goto done;
    hex32(receipt.engine_binding,engine);hex32(receipt.nonce,nonce);hex32(receipt.request_digest,request);
    int n=snprintf(payload,sizeof(payload),"{\"action\":\"%s\",\"engine_binding\":\"%s\",\"expires_at\":%" PRIu64 ",\"issued_at\":%" PRIu64 ",\"nonce\":\"%s\",\"protocol\":\"imortal-native-reference-receipt-v1\",\"request_digest\":\"%s\",\"result\":true}",action,engine,receipt.expires_at,receipt.issued_at,nonce,request);
    if(n<=0||(size_t)n>=sizeof(payload)||!SHA256((const unsigned char*)payload,(size_t)n,payload_hash)||
       !SHA256(profile.public_key_der,profile.public_key_length,fingerprint))goto done;
    hex32(payload_hash,payload_hex);hex32(fingerprint,key_hash);
    n=snprintf(domain,sizeof(domain),"{\"algorithm\":\"EC_SIGN_P256_SHA256\",\"key_fingerprint\":\"%s\",\"key_version\":\"%s\",\"payload_sha256\":\"%s\",\"protocol\":\"imortal-protected-signature-v2\",\"role\":\"checkpoint\"}",key_hash,profile.key_version,payload_hex);
    if(n<=0||(size_t)n>=sizeof(domain)||(verify=EVP_MD_CTX_new())==NULL||
       EVP_DigestVerifyInit_ex(verify,NULL,"SHA256",library,"provider=default",key,NULL)!=1||
       EVP_DigestVerify(verify,signature_der,(size_t)sig_length,(const unsigned char*)domain,(size_t)n)!=1||
       admitted(profile,context)!=1||clock(&after,context)!=1||after<now||after>=receipt.expires_at||
       imortal_runtime_guard_check()!=0)goto done;
    result=1;
done:
    BN_free(r);BN_free(s);BN_free(order);BN_free(half);ECDSA_SIG_free(signature);EVP_MD_CTX_free(verify);
    EVP_PKEY_free(key);if(provider)OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(library);ERR_clear_error();return result;
}
