#define _GNU_SOURCE
#include "../provider_receive.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
static void pair(int p[2]){assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,p));for(unsigned i=0;i<2;i++){int yes=1;struct timeval t={1,0};assert(!setsockopt(p[i],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));assert(!setsockopt(p[i],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(p[i],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}}
static unsigned descriptors(void){unsigned n=0;for(int fd=0;fd<256;fd++)if(fcntl(fd,F_GETFD)>=0)n++;return n;}
int main(void){
    setbuf(stdout,NULL);
    struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));assert(geteuid()!=0);
    const char *labels[]={"valid-unverified","wrong-pid","wrong-uid","short","oversized","empty","rights","wrong-role","denied","magic","timeout","changed-binding","invalid-index","unguarded","control-truncation","second-role-valid-unverified","eof","null-profile","null-requests","null-output"};
    for(unsigned mode=0;mode<20;mode++){
        int control[2],channels[2][2];pair(control);pair(channels[0]);pair(channels[1]);
        struct imortal_provider_channels p={.version=1,.count=2};memset(p.workload_binding,1,32);
        for(unsigned i=0;i<2;i++){p.channels[i]=(struct imortal_provider_channel){.role=i+1,.timeout_ms=1000,.descriptor=channels[i][0],.actor_pid=i?1000000000:getpid(),.actor_uid=geteuid(),.creator_pid=getpid(),.creator_uid=geteuid()};memset(p.channels[i].role_binding,(int)i+2,32);}
        if(mode==1)p.channels[0].actor_pid+=100000;
        if(mode==2)p.channels[0].actor_uid++;
        if(mode==15){p.channels[0].actor_pid=1000000000;p.channels[1].actor_pid=getpid();}
        unsigned char nonce[32];memset(nonce,7,32);struct imortal_provider_request requests[2];

        pid_t worker=fork();assert(worker>=0);
        if(!worker){
            close(channels[0][1]);close(channels[1][1]);
            assert(!imortal_provider_bound_requests(&p,control[0],-1,nonce,1000,requests));
            if(mode==11)requests[0].channel_digest[0]^=1;
            struct imortal_provider_receipt receipt,zero={0};memset(&receipt,255,sizeof(receipt));
            unsigned before=descriptors();if(mode!=13)assert(!imortal_runtime_guard_init());
            int accepted=imortal_provider_receive_receipt(mode==17?NULL:&p,control[0],-1,mode==18?NULL:requests,mode==12?2:mode==15?1:0,mode==19?NULL:&receipt);
            assert(accepted==(mode==0||mode==15));if(!accepted&&mode!=19)assert(!memcmp(&receipt,&zero,sizeof(zero)));else if(accepted)assert(receipt.approved==1&&receipt.issued_at==1000&&receipt.expires_at==1010&&receipt.signature[0]==9);
            assert(before==descriptors());_exit(0);
        }
        unsigned char packet[128]={0};memcpy(packet,"IMPA0001",8);packet[11]=1;packet[15]=1;packet[22]=3;packet[23]=232;packet[30]=3;packet[31]=242;memset(packet+32,9,64);
        if(mode==7)packet[11]=2;
        if(mode==8)packet[15]=0;
        if(mode==9)packet[0]^=1;
        if(mode==15)packet[11]=2;
        if(mode==6||mode==14){
            int fds[80];for(unsigned i=0;i<80;i++)fds[i]=control[0];
            union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(fds))];} ancillary={0};
            struct iovec io={packet,96};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=CMSG_SPACE(mode==6?sizeof(int):sizeof(fds))};
            struct cmsghdr *h=CMSG_FIRSTHDR(&message);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(mode==6?sizeof(int):sizeof(fds));memcpy(CMSG_DATA(h),fds,mode==6?sizeof(int):sizeof(fds));assert(sendmsg(channels[0][1],&message,MSG_NOSIGNAL)==96);
        }else if(mode==16){close(channels[0][1]);channels[0][1]=-1;}
        else if(mode!=10){ssize_t length=mode==3?95:mode==4?128:mode==5?0:96;assert(send(channels[mode==15?1:0][1],packet,(size_t)length,MSG_NOSIGNAL)==length);}
        int status;assert(waitpid(worker,&status,0)==worker&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
        for(unsigned i=0;i<2;i++){close(channels[i][0]);close(channels[i][1]);}close(control[0]);close(control[1]);printf("provider-receive-%s-passed\n",labels[mode]);
    }
    return 0;
}
