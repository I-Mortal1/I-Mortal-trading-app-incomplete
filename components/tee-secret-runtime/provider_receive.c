#define _GNU_SOURCE
#include "provider_receive.h"
#include "runtime_guard.h"
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static uint64_t number(const unsigned char *p,unsigned size){uint64_t n=0;for(unsigned i=0;i<size;i++)n=(n<<8)|p[i];return n;}
static int bound(const struct imortal_provider_channels *profile,int control,int store,const struct imortal_provider_request requests[2]){
    struct imortal_provider_request expected[2];
    if(imortal_provider_bound_requests(profile,control,store,requests[0].nonce,requests[0].started_at,expected))return 0;
    for(unsigned i=0;i<2;i++)if(expected[i].role!=requests[i].role||expected[i].started_at!=requests[i].started_at||memcmp(expected[i].nonce,requests[i].nonce,32)||memcmp(expected[i].workload,requests[i].workload,32)||memcmp(expected[i].role_binding,requests[i].role_binding,32)||memcmp(expected[i].channel_digest,requests[i].channel_digest,32))return 0;
    return 1;
}
int imortal_provider_receive_receipt(const struct imortal_provider_channels *input,int control,int store,const struct imortal_provider_request input_requests[2],unsigned role_index,struct imortal_provider_receipt *output){
    if(!output)return 0;
    memset(output,0,sizeof(*output));
    if(!input||!input_requests||role_index>=2||imortal_runtime_guard_check())return 0;
    const struct imortal_provider_channels profile=*input;
    const struct imortal_provider_request requests[2]={input_requests[0],input_requests[1]};
    if(!bound(&profile,control,store,requests))return 0;
    const struct imortal_provider_channel channel=profile.channels[role_index];
    unsigned char packet[96]={0};struct iovec io={packet,sizeof(packet)};
    union {struct cmsghdr align;unsigned char bytes[256];} ancillary={0};
    struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};
    ssize_t received=recvmsg(channel.descriptor,&message,MSG_CMSG_CLOEXEC);
    if(received<0)return 0; /* Never parse ancillary data from a failed receive. */
    unsigned credentials=0;int bad=0;
    for(struct cmsghdr *header=CMSG_FIRSTHDR(&message);header;header=CMSG_NXTHDR(&message,header)){
        if(header->cmsg_level==SOL_SOCKET&&header->cmsg_type==SCM_RIGHTS&&header->cmsg_len>=CMSG_LEN(0)){
            size_t count=(header->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int*)CMSG_DATA(header);
            for(size_t i=0;i<count;i++)close(fds[i]);
            bad=1;
        }else if(header->cmsg_level==SOL_SOCKET&&header->cmsg_type==SCM_CREDENTIALS&&header->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
            struct ucred sender;memcpy(&sender,CMSG_DATA(header),sizeof(sender));credentials++;
            if(sender.pid!=channel.actor_pid||sender.uid!=channel.actor_uid)bad=1;
        }else bad=1;
    }
    if(received!=96||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||bad||credentials!=1||memcmp(packet,"IMPA0001",8)||number(packet+8,4)!=channel.role||number(packet+12,4)!=1||imortal_runtime_guard_check()||!bound(&profile,control,store,requests))return 0;
    struct imortal_provider_receipt receipt={.approved=1,.issued_at=number(packet+16,8),.expires_at=number(packet+24,8)};
    memcpy(receipt.signature,packet+32,64);*output=receipt;return 1;
}
