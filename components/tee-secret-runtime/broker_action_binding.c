#include "broker_action_binding.h"
#include <openssl/evp.h>
#include <string.h>

static int nonzero(const uint8_t *p,size_t size){
    unsigned value=0;for(size_t i=0;i<size;i++)value|=p[i];return value!=0;
}
static void number(uint8_t *out,uint64_t value,unsigned size){
    for(unsigned i=0;i<size;i++)out[size-i-1]=(uint8_t)(value>>(8*i));
}
static int digest(const char *domain,size_t domain_size,const uint8_t *body,size_t size,uint8_t out[32]){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();if(!ctx)return 0;
    unsigned length=0;
    int ok=EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1&&
        EVP_DigestUpdate(ctx,domain,domain_size)==1&&EVP_DigestUpdate(ctx,body,size)==1&&
        EVP_DigestFinal_ex(ctx,out,&length)==1&&length==32;
    EVP_MD_CTX_free(ctx);return ok;
}
int imortal_broker_action_binding(const struct imortal_receiver_message *input,
    const struct imortal_broker_writer_pipe *input_pipe,const uint8_t input_epoch[32],
    uint8_t replay_key[32],uint8_t scope[32]){
    if(!input||!input_pipe||!input_epoch||!replay_key||!scope)return 0;
    uintptr_t a=(uintptr_t)replay_key,b=(uintptr_t)scope;
    if((a<=b?b-a:a-b)<32)return 0;
    const struct imortal_receiver_message claim=*input;
    const struct imortal_broker_writer_pipe pipe=*input_pipe;
    uint8_t epoch[32];memcpy(epoch,input_epoch,32);
    if(!claim.started_at||claim.started_at>INT64_MAX-15||pipe.descriptor<3||
       !pipe.device||!pipe.inode||!pipe.owner||!pipe.group||
       (dev_t)(uint64_t)pipe.device!=pipe.device||(ino_t)(uint64_t)pipe.inode!=pipe.inode||
       (uid_t)(uint32_t)pipe.owner!=pipe.owner||(gid_t)(uint32_t)pipe.group!=pipe.group||
       !nonzero(epoch,32)||!nonzero(claim.workload,32)||!nonzero(claim.peer_digest,32)||
       !nonzero(claim.account,32)||!nonzero(claim.session,32)||!nonzero(claim.frame_sha256,32)||
       !nonzero(claim.request_id,16)||!nonzero(claim.nonce,32)||
       !nonzero(claim.role_bindings[0],32)||!nonzero(claim.role_bindings[1],32))return 0;
    uint8_t body[340],key_body[48],key[32],bound[32];
    number(body,claim.started_at,8);
    memcpy(body+8,claim.workload,32);memcpy(body+40,claim.peer_digest,32);
    memcpy(body+72,claim.account,32);memcpy(body+104,claim.session,32);
    memcpy(body+136,claim.frame_sha256,32);memcpy(body+168,claim.request_id,16);
    memcpy(body+184,claim.nonce,32);memcpy(body+216,claim.role_bindings[0],32);
    memcpy(body+248,claim.role_bindings[1],32);
    number(body+280,(uint32_t)pipe.descriptor,4);number(body+284,(uint64_t)pipe.device,8);
    number(body+292,(uint64_t)pipe.inode,8);number(body+300,(uint32_t)pipe.owner,4);
    number(body+304,(uint32_t)pipe.group,4);memcpy(body+308,epoch,32);
    memcpy(key_body,claim.account,32);memcpy(key_body+32,claim.request_id,16);
    static const char key_domain[]="I_Mortal:PUBLIC_MARKET_WRITE_REPLAY:V1";
    static const char scope_domain[]="I_Mortal:PUBLIC_MARKET_WRITE_SCOPE:V1";
    if(!digest(key_domain,sizeof(key_domain)-1,key_body,sizeof(key_body),key)||
       !digest(scope_domain,sizeof(scope_domain)-1,body,sizeof(body),bound))return 0;
    memcpy(replay_key,key,32);memcpy(scope,bound,32);return 1;
}
