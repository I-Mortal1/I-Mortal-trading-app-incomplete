#define _GNU_SOURCE
#include "registry_adapter.h"
#include "runtime_guard.h"
#include <openssl/sha.h>
#include <sys/random.h>
#include <stdio.h>
#include <string.h>
static int nonzero(const unsigned char *value){unsigned v=0;for(unsigned i=0;i<32;i++)v|=value[i];return v!=0;}
static void hex32(const unsigned char input[32],char output[65]){
    static const char digits[]="0123456789abcdef";
    for(unsigned i=0;i<32;i++){output[2*i]=digits[input[i]>>4];output[2*i+1]=digits[input[i]&15];}output[64]=0;
}
int imortal_registry_adapter_init(struct imortal_registry_adapter *adapter,const struct imortal_registry_adapter_config *config){
    if(!adapter||!config||adapter->initialized||!config->clock||!config->admitted||!config->exchange||
       !nonzero(config->engine_binding)||!nonzero(config->receipt_key_ref)||!nonzero(config->receipt_public_key_digest)||
       !config->profile.public_key_length||config->profile.public_key_length>128||imortal_runtime_guard_check()!=0)return 0;
    adapter->config=*config;adapter->active=0;adapter->burned_count=0;
    memset(adapter->burned_commits,0,sizeof(adapter->burned_commits));adapter->initialized=1;return 1;
}
int imortal_registry_worker_callback(enum imortal_reference_phase phase,struct imortal_worker_reference_record record,void *context){
    struct imortal_registry_adapter *adapter=context;
    if(!adapter||adapter->initialized!=1||adapter->active||adapter->burned_count>15||imortal_runtime_guard_check()!=0||
       (phase!=IMORTAL_REFERENCE_COMMIT&&phase!=IMORTAL_REFERENCE_CURRENT))return 0;
    const struct imortal_registry_adapter_config config=adapter->config;
    if(!config.clock||!config.admitted||!config.exchange||record.protocol_version!=1||(record.purpose!=1&&record.purpose!=2)||
       memcmp(record.engine_binding,config.engine_binding,32)||memcmp(record.receipt_key_ref,config.receipt_key_ref,32)||
       memcmp(record.receipt_public_key_digest,config.receipt_public_key_digest,32)||
       !memcmp(record.key_ref,record.receipt_key_ref,32))return 0;
    const unsigned char *values[]={record.authorization_digest,record.engine_binding,record.enrollment_operation_digest,
        record.key_ref,record.public_key,record.receipt_key_ref,record.receipt_public_key_digest,record.reference_envelope_digest,record.scope_digest};
    char fields[9][65],body[1536];
    for(unsigned i=0;i<9;i++){if(!nonzero(values[i]))return 0;hex32(values[i],fields[i]);}
    int n=snprintf(body,sizeof(body),"{\"authorization_digest\":\"%s\",\"engine_binding\":\"%s\",\"enrollment_operation_digest\":\"%s\",\"key_ref\":\"%s\",\"protocol_version\":1,\"public_key\":\"%s\",\"purpose\":%u,\"receipt_key_ref\":\"%s\",\"receipt_public_key_digest\":\"%s\",\"reference_envelope_digest\":\"%s\",\"scope_digest\":\"%s\"}",fields[0],fields[1],fields[2],fields[3],fields[4],record.purpose,fields[5],fields[6],fields[7],fields[8]);
    unsigned char record_hash[32];
    if(n<=0||(size_t)n>=sizeof(body)||!SHA256((const unsigned char*)body,(size_t)n,record_hash))return 0;
    if(phase==IMORTAL_REFERENCE_COMMIT){
        if(adapter->burned_count==15)return 0;
        for(unsigned i=0;i<adapter->burned_count;i++)if(!memcmp(adapter->burned_commits[i],record_hash,32))return 0;
    }
    adapter->active=1;int result=0;
    struct imortal_registry_challenge challenge={.action=(unsigned)phase};
    memcpy(challenge.engine_binding,record.engine_binding,32);
    unsigned char response[IMORTAL_REGISTRY_RESPONSE_MAX];size_t response_length=sizeof(response);
    char nonce[65],request[2048];struct imortal_registry_receipt receipt;
    if(config.clock(&challenge.started_at,config.context)!=1||challenge.started_at>INT64_MAX-15||
       config.admitted(config.profile,config.context)!=1||getrandom(challenge.nonce,32,0)!=32||!nonzero(challenge.nonce))goto done;
    hex32(challenge.nonce,nonce);
    n=snprintf(request,sizeof(request),"{\"action\":\"%s\",\"engine_binding\":\"%s\",\"nonce\":\"%s\",\"protocol\":\"imortal-native-reference-request-v1\",\"record\":%s}",phase==IMORTAL_REFERENCE_COMMIT?"commit":"current",fields[1],nonce,body);
    if(n<=0||(size_t)n>=sizeof(request)||!SHA256((const unsigned char*)request,(size_t)n,challenge.request_digest))goto done;
    /* Burn before the first outbound byte, regardless of transport/result. */
    if(phase==IMORTAL_REFERENCE_COMMIT)memcpy(adapter->burned_commits[adapter->burned_count++],record_hash,32);
    if(config.exchange((const unsigned char*)request,(size_t)n,response,&response_length,config.context)!=1||
       !imortal_registry_decode(response,response_length,&receipt)||
       !imortal_registry_verify(&config.profile,&challenge,&receipt,config.clock,config.admitted,config.context))goto done;
    result=1;
done:adapter->active=0;return result;
}
