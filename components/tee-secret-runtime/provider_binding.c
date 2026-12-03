#define _GNU_SOURCE
#include "provider_binding.h"
#include <openssl/sha.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
static void append(unsigned char **position,uint64_t value){for(unsigned i=0;i<8;i++)(*position)[7-i]=(unsigned char)(value>>(i*8));*position+=8;}
static int identity(int fd,int socket,unsigned char **position){
    struct stat value;if(fstat(fd,&value))return -1;
    append(position,(uint64_t)value.st_dev);append(position,(uint64_t)value.st_ino);
    append(position,(uint64_t)value.st_mode);append(position,(uint64_t)value.st_uid);append(position,(uint64_t)value.st_gid);
    if(socket){
        uint64_t cookie=0;struct ucred peer;socklen_t size=sizeof(cookie);
        if(getsockopt(fd,SOL_SOCKET,SO_COOKIE,&cookie,&size)||size!=sizeof(cookie)||!cookie)return -1;
        size=sizeof(peer);if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size)||size!=sizeof(peer))return -1;
        append(position,cookie);append(position,(uint64_t)peer.pid);append(position,peer.uid);append(position,peer.gid);
    }
    return 0;
}
static int capture(const struct imortal_provider_channels *profile,int control,int store,unsigned char output[2][32]){
    static const unsigned char domain[]="I-MORTAL:KERNEL-PROVIDER-CHANNEL:V1";
    if(imortal_provider_channels_check(profile,control,store))return -1;
    for(unsigned i=0;i<2;i++){
        unsigned char message[512],*position=message;const struct imortal_provider_channel *c=&profile->channels[i];
        memcpy(position,domain,sizeof(domain));position+=sizeof(domain);
        append(&position,profile->version);append(&position,profile->count);
        memcpy(position,profile->workload_binding,32);position+=32;
        append(&position,c->role);append(&position,c->timeout_ms);append(&position,(uint64_t)c->actor_pid);append(&position,c->actor_uid);append(&position,(uint64_t)c->creator_pid);append(&position,c->creator_uid);
        memcpy(position,c->role_binding,32);position+=32;
        if(identity(control,1,&position)||identity(c->descriptor,1,&position))return -1;
        append(&position,store>=0?1:0);if(store>=0&&identity(store,0,&position))return -1;
        if(!SHA256(message,(size_t)(position-message),output[i]))return -1;
    }
    return 0;
}
int imortal_provider_channel_bindings(const struct imortal_provider_channels *input,int control,int store,unsigned char output[2][32]){
    if(!output)return -1;
    memset(output,0,64);if(!input)return -1;
    const struct imortal_provider_channels profile=*input;unsigned char first[2][32],second[2][32];
    if(capture(&profile,control,store,first)||capture(&profile,control,store,second)||memcmp(first,second,64))return -1;
    memcpy(output,first,64);return 0;
}
int imortal_provider_bound_requests(const struct imortal_provider_channels *input,int control,int store,const unsigned char nonce[32],uint64_t started_at,struct imortal_provider_request output[2]){
    if(!output)return -1;
    memset(output,0,2*sizeof(*output));if(!input||!nonce||started_at>INT64_MAX-15)return -1;
    const struct imortal_provider_channels profile=*input;unsigned char challenge[32],bindings[2][32],seen=0;
    memcpy(challenge,nonce,32);for(unsigned i=0;i<32;i++)seen|=challenge[i];
    if(!seen||imortal_provider_channel_bindings(&profile,control,store,bindings))return -1;
    for(unsigned i=0;i<2;i++){
        output[i].role=profile.channels[i].role;output[i].started_at=started_at;
        memcpy(output[i].workload,profile.workload_binding,32);memcpy(output[i].role_binding,profile.channels[i].role_binding,32);
        memcpy(output[i].channel_digest,bindings[i],32);memcpy(output[i].nonce,challenge,32);
    }
    return 0;
}
