#define _GNU_SOURCE
#include "../runtime_guard.h"
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
int main(int argc,char **argv){
    if(argc!=2||geteuid()==0)return 1;
    unsigned char packet[300]={0};size_t offset=0;
    while(offset<188){ssize_t n=read(0,packet+offset,188-offset);if(n<=0)return 2;offset+=(size_t)n;}
    int rights=-1,with_rights=strstr(argv[1],"rights")!=NULL;
    if(with_rights){rights=open("/dev/null",O_RDONLY|O_CLOEXEC);if(rights<4)return 3;}
    close(0);if(fcntl(3,F_SETFD,FD_CLOEXEC))return 6;
    struct timeval timeout={2,0};if(setsockopt(3,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)))return 7;
    if(imortal_runtime_guard_init())return 8;
    if(!strcmp(argv[1],"closed")){close(3);return 0;}
    size_t length=!strncmp(argv[1],"empty",5)?0:!strcmp(argv[1],"oversize")?300:188;
    struct iovec io={packet,length};union{struct cmsghdr align;unsigned char bytes[512];} ancillary={0};
    struct msghdr message={.msg_iov=&io,.msg_iovlen=1};
    if(with_rights){
        unsigned count=!strcmp(argv[1],"empty-many-rights")?100:1;
        message.msg_control=ancillary.bytes;message.msg_controllen=CMSG_SPACE(count*sizeof(int));
        struct cmsghdr *header=CMSG_FIRSTHDR(&message);header->cmsg_level=SOL_SOCKET;header->cmsg_type=SCM_RIGHTS;header->cmsg_len=CMSG_LEN(count*sizeof(int));
        for(unsigned i=0;i<count;i++)((int*)CMSG_DATA(header))[i]=rights;
    }
    ssize_t sent=sendmsg(3,&message,MSG_NOSIGNAL);if(rights>=0)close(rights);
    int expects_success=!strcmp(argv[1],"ok")||!strcmp(argv[1],"two");
    if(sent!=(ssize_t)length)return expects_success?9:0;
    unsigned char response[97]={0};io=(struct iovec){response,sizeof(response)};
    memset(&ancillary,0,sizeof(ancillary));message=(struct msghdr){.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};
    ssize_t received=recvmsg(3,&message,MSG_CMSG_CLOEXEC);unsigned credentials=0;int bad=0;
    if(received>=0)for(struct cmsghdr *h=CMSG_FIRSTHDR(&message);h;h=CMSG_NXTHDR(&message,h)){
        if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS&&h->cmsg_len==CMSG_LEN(sizeof(struct ucred))){
            struct ucred sender;memcpy(&sender,CMSG_DATA(h),sizeof(sender));credentials++;
            if(sender.pid!=getppid()||sender.uid!=geteuid())bad=1;
        }else if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_RIGHTS&&h->cmsg_len>=CMSG_LEN(0)){
            size_t n=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);for(size_t i=0;i<n;i++)close(((int*)CMSG_DATA(h))[i]);bad=1;
        }else bad=1;
    }
    int valid=received==96&&!bad&&credentials==1&&!(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC))&&!memcmp(response,"IMPA0001",8);
    if(expects_success&&!valid)return 10;
    if(!expects_success&&valid)return 11;
    if(!strcmp(argv[1],"two")){
        if(send(3,packet,188,MSG_NOSIGNAL)==188&&recv(3,response,sizeof(response),0)>0)return 12;
    }
    close(3);return 0;
}
