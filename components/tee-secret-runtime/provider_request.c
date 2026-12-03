#define _GNU_SOURCE
#include "provider_request.h"
#include "runtime_guard.h"
#include <string.h>
#include <sys/socket.h>
static void put(unsigned char *p,uint64_t n,unsigned bytes){for(unsigned i=0;i<bytes;i++)p[bytes-i-1]=(unsigned char)(n>>(8*i));}
static int nonzero(const unsigned char value[32]){unsigned seen=0;for(unsigned i=0;i<32;i++)seen|=value[i];return seen!=0;}
int imortal_provider_send_requests(const struct imortal_provider_channels *input,int control,int store,const struct imortal_provider_authority input_authorities[2],const struct imortal_provider_request input_requests[2]){
    if(!input||!input_authorities||!input_requests||imortal_runtime_guard_check())return 0;
    const struct imortal_provider_channels profile=*input;
    const struct imortal_provider_authority authorities[2]={input_authorities[0],input_authorities[1]};
    const struct imortal_provider_request requests[2]={input_requests[0],input_requests[1]};
    struct imortal_provider_request expected[2];
    if(imortal_provider_bound_requests(&profile,control,store,requests[0].nonce,requests[0].started_at,expected))return 0;
    for(unsigned i=0;i<2;i++){
        if(authorities[i].role!=i+1||!authorities[i].version||authorities[i].version>INT64_MAX||!nonzero(authorities[i].fingerprint)||expected[i].role!=requests[i].role||expected[i].started_at!=requests[i].started_at||memcmp(expected[i].workload,requests[i].workload,32)||memcmp(expected[i].role_binding,requests[i].role_binding,32)||memcmp(expected[i].channel_digest,requests[i].channel_digest,32)||memcmp(expected[i].nonce,requests[i].nonce,32))return 0;
    }
    if(!memcmp(authorities[0].fingerprint,authorities[1].fingerprint,32))return 0;
    for(unsigned i=0;i<2;i++){
        unsigned char packet[188];memcpy(packet,"IMPAQ001",8);put(packet+8,requests[i].role,4);put(packet+12,authorities[i].version,8);
        memcpy(packet+20,authorities[i].fingerprint,32);memcpy(packet+52,requests[i].workload,32);memcpy(packet+84,requests[i].role_binding,32);memcpy(packet+116,requests[i].channel_digest,32);memcpy(packet+148,requests[i].nonce,32);put(packet+180,requests[i].started_at,8);
        if(imortal_runtime_guard_check()||imortal_provider_channels_check(&profile,control,store)||send(profile.channels[i].descriptor,packet,sizeof(packet),MSG_NOSIGNAL)!=(ssize_t)sizeof(packet))return 0;
    }
    return !imortal_runtime_guard_check();
}
