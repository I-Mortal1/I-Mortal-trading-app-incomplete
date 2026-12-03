#define _GNU_SOURCE
#include "registry_ipc.h"
#include "runtime_guard.h"
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
static const unsigned char magic[8]={'I','M','R','E','G','0','0','1'};
int imortal_registry_ipc_init(struct imortal_registry_ipc *channel,int fd,pid_t actor,uid_t actor_uid,pid_t creator,uid_t creator_uid){
    if(!channel||channel->initialized||fd<3||actor<=0||!actor_uid||creator<=0||imortal_runtime_guard_check()!=0)return 0;
    int kind=0;socklen_t length=sizeof(kind);struct sockaddr_un address;socklen_t address_length=sizeof(address);
    struct ucred peer;socklen_t peer_length=sizeof(peer);int passcred=1;struct timeval timeout={7,0};
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&length)||kind!=SOCK_SEQPACKET||
       getsockname(fd,(struct sockaddr*)&address,&address_length)||address.sun_family!=AF_UNIX||
       getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&peer_length)||peer.pid!=creator||peer.uid!=creator_uid||
       setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&passcred,sizeof(passcred))||
       fcntl(fd,F_SETFD,FD_CLOEXEC)||
       setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))||setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)))return 0;
    channel->descriptor=fd;channel->actor_pid=actor;channel->actor_uid=actor_uid;channel->active=0;channel->exchanges=0;channel->initialized=1;return 1;
}
int imortal_registry_ipc_close(struct imortal_registry_ipc *channel){
    if(!channel||channel->initialized!=1||channel->active)return 0;
    close(channel->descriptor);channel->descriptor=-1;channel->initialized=2;return 1;
}
int imortal_registry_ipc_exchange(const unsigned char *request,size_t length,unsigned char output[1024],size_t *output_length,void *context){
    struct imortal_registry_ipc *channel=context;
    if(!output||!output_length)return 0;
    size_t capacity=*output_length;*output_length=0;
    /* I_Mortal: reject a short logical output capacity before clearing a full
     * response. Never write beyond the caller-declared capacity on rejection. */
    memset(output,0,capacity<1024?capacity:1024);
    if(!channel||channel->initialized!=1||channel->active||!request||!length||length>2048||capacity<1024||imortal_runtime_guard_check()!=0)return 0;
    if(channel->exchanges>=512){imortal_registry_ipc_close(channel);return 0;}
    channel->active=1;channel->exchanges++;int result=0;
    unsigned char packet[2064]={0};memcpy(packet,magic,8);packet[8]=1;
    for(unsigned i=0;i<4;i++){packet[15-i]=(unsigned char)(length>>(8*i));}
    memcpy(packet+16,request,length);
    if(send(channel->descriptor,packet,16+length,MSG_NOSIGNAL)!=(ssize_t)(16+length))goto done;
    unsigned char response[1040];struct iovec io={response,sizeof(response)};
    union {struct cmsghdr aligned;unsigned char bytes[256];} control={0};
    struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
    ssize_t received=recvmsg(channel->descriptor,&message,MSG_CMSG_CLOEXEC);unsigned credentials=0;int bad=0;
    if(received<0)goto done;
    for(struct cmsghdr *header=CMSG_FIRSTHDR(&message);header;header=CMSG_NXTHDR(&message,header)){
        if(header->cmsg_level==SOL_SOCKET&&header->cmsg_type==SCM_RIGHTS&&header->cmsg_len>=CMSG_LEN(0)){
            size_t count=(header->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int*)CMSG_DATA(header);
            for(size_t i=0;i<count;i++){close(fds[i]);}
            bad=1;
        }else if(header->cmsg_level==SOL_SOCKET&&header->cmsg_type==SCM_CREDENTIALS&&header->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
            struct ucred sender;memcpy(&sender,CMSG_DATA(header),sizeof(sender));credentials++;
            if(sender.pid!=channel->actor_pid||sender.uid!=channel->actor_uid)bad=1;
        }else bad=1;
    }
    if(received<16||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||bad||credentials!=1||memcmp(response,magic,8)||
       response[8]!=1||response[9]!=0||response[10]||response[11]||imortal_runtime_guard_check()!=0)goto done;
    size_t actual=0;for(unsigned i=0;i<4;i++)actual=(actual<<8)|response[12+i];
    if(!actual||actual>1024||received!=(ssize_t)(16+actual))goto done;
    memcpy(output,response+16,actual);*output_length=actual;result=1;
done:channel->active=0;if(!result)imortal_registry_ipc_close(channel);return result;
}
