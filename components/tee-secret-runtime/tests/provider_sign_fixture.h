/* Test-only in-memory signing; excluded from every release archive. */
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <string.h>
static void be(unsigned char *p,uint64_t n,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(unsigned char)(n>>(8*i));}
static void sign_fixture(EVP_PKEY *key,struct imortal_provider_authority a,struct imortal_provider_request q,struct imortal_provider_receipt *r){
    /* Independent fixed-offset encoding, including the domain's terminating NUL. */
    static const unsigned char domain[]="I-MORTAL:PROVIDER-ADMISSION:V1";
    unsigned char data[sizeof(domain)+200],der[80];memcpy(data,domain,sizeof(domain));unsigned char *p=data+sizeof(domain);
    be(p,q.role,4);be(p+4,a.version,8);memcpy(p+12,a.fingerprint,32);memcpy(p+44,q.workload,32);memcpy(p+76,q.role_binding,32);memcpy(p+108,q.channel_digest,32);memcpy(p+140,q.nonce,32);be(p+172,q.started_at,8);be(p+180,r->issued_at,8);be(p+188,r->expires_at,8);be(p+196,r->approved,4);
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();size_t length=sizeof(der);assert(ctx&&EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)==1&&EVP_DigestSign(ctx,der,&length,data,sizeof(data))==1);EVP_MD_CTX_free(ctx);
    const unsigned char *position=der;ECDSA_SIG *signature=d2i_ECDSA_SIG(NULL,&position,(long)length);assert(signature);const BIGNUM *x,*y;ECDSA_SIG_get0(signature,&x,&y);BIGNUM *order=NULL,*half=NULL,*low=BN_dup(y);assert(BN_hex2bn(&order,"FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));half=BN_dup(order);assert(low&&half&&BN_rshift1(half,half));if(BN_cmp(low,half)>0)assert(BN_sub(low,order,low));assert(BN_bn2binpad(x,r->signature,32)==32&&BN_bn2binpad(low,r->signature+32,32)==32);BN_free(low);BN_free(half);BN_free(order);ECDSA_SIG_free(signature);
}
