#define _GNU_SOURCE
#include "provider_channels.h"
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
static int nonzero(const unsigned char value[32]){unsigned char seen=0;for(unsigned i=0;i<32;i++)seen|=value[i];return seen!=0;}
static int same(const struct stat *a,const struct stat *b){return a->st_dev==b->st_dev&&a->st_ino==b->st_ino;}
static int timeout(int fd,int option,unsigned ms){
    struct timeval value={0};socklen_t size=sizeof(value);
    if(getsockopt(fd,SOL_SOCKET,option,&value,&size)||size!=sizeof(value)||value.tv_sec<0||value.tv_sec>7||value.tv_usec<0||value.tv_usec>=1000000)return 0;
    return (uint64_t)value.tv_sec*1000000+(uint64_t)value.tv_usec==(uint64_t)ms*1000;
}
int imortal_provider_channels_check(const struct imortal_provider_channels *input,int control,int store){
    if(!input)return -1;
    const struct imortal_provider_channels profile=*input;
    if(control<3||store < -1||profile.version!=1||profile.count!=2||!nonzero(profile.workload_binding))return -1;
    struct stat descriptors[4];unsigned used=0;
    if(fstat(control,&descriptors[used])||!S_ISSOCK(descriptors[used].st_mode))return -1;
    used++;
    if(store>=0){
        int flags=fcntl(store,F_GETFL),descriptor_flags=fcntl(store,F_GETFD);
        if(store<3||flags<0||(flags&O_ACCMODE)!=O_RDONLY||(flags&(O_PATH|O_NONBLOCK))||descriptor_flags<0||!(descriptor_flags&FD_CLOEXEC)||fstat(store,&descriptors[used])||!S_ISDIR(descriptors[used].st_mode)||descriptors[used].st_uid!=geteuid()||(descriptors[used].st_mode&07777)!=0700)return -1;
        used++;
    }
    for(unsigned i=0;i<2;i++){
        const struct imortal_provider_channel *channel=&profile.channels[i];
        int fd=channel->descriptor,flags=fcntl(fd,F_GETFL),descriptor_flags=fcntl(fd,F_GETFD);
        if(channel->role!=i+1||fd<3||channel->actor_pid<=0||channel->actor_pid==getpid()||channel->creator_pid<=0||!channel->actor_uid||!channel->creator_uid||channel->timeout_ms<250||channel->timeout_ms>7000||!nonzero(channel->role_binding)||flags<0||(flags&O_ACCMODE)!=O_RDWR||(flags&O_NONBLOCK)||descriptor_flags<0||!(descriptor_flags&FD_CLOEXEC)||fstat(fd,&descriptors[used])||!S_ISSOCK(descriptors[used].st_mode))return -1;
        for(unsigned j=0;j<used;j++)if(same(&descriptors[j],&descriptors[used]))return -1;
        int kind=0,credentials=0;struct sockaddr_un address={0};struct ucred creator;
        socklen_t length=sizeof(kind),address_length=sizeof(address),creator_length=sizeof(creator);
        if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&length)||length!=sizeof(kind)||kind!=SOCK_SEQPACKET||getsockname(fd,(struct sockaddr*)&address,&address_length)||address.sun_family!=AF_UNIX||getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&creator,&creator_length)||creator_length!=sizeof(creator)||creator.pid!=channel->creator_pid||creator.uid!=channel->creator_uid)return -1;
        length=sizeof(credentials);
        if(getsockopt(fd,SOL_SOCKET,SO_PASSCRED,&credentials,&length)||length!=sizeof(credentials)||credentials!=1||!timeout(fd,SO_RCVTIMEO,channel->timeout_ms)||!timeout(fd,SO_SNDTIMEO,channel->timeout_ms))return -1;
        used++;
    }
    if(profile.channels[0].actor_pid==profile.channels[1].actor_pid||!memcmp(profile.channels[0].role_binding,profile.channels[1].role_binding,32))return -1;
    return 0;
}
