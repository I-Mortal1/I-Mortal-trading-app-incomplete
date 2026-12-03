/* I_Mortal diagnostic-only transport; fixed public frames, never signing authority. */
#define _GNU_SOURCE
#include "../runtime_guard.h"
#include "../filesystem_guard.h"
#include "../descriptor_decimal.h"
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int frame(int fd,const char *text) {
    size_t length=strlen(text);
    return send(fd,text,length,MSG_NOSIGNAL)==(ssize_t)length ? 0 : -1;
}
int main(int argc,char **argv) {
    int fd;
    if(argc!=2 || imortal_parse_descriptor_decimal(argv[1],&fd) || fd<3) return 2;
    if(imortal_runtime_guard_null_standard_streams() ||
       imortal_runtime_guard_inherited_descriptors(&fd,1)) return 3;
    int kind=0,passcred=0; socklen_t size=sizeof(kind);
    struct ucred peer; socklen_t peer_size=sizeof(peer);
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&size) || kind!=SOCK_SEQPACKET) return 4;
    size=sizeof(passcred);
    if(getsockopt(fd,SOL_SOCKET,SO_PASSCRED,&passcred,&size) || passcred!=1 ||
       getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&peer_size) ||
       peer_size!=sizeof(peer) || peer.pid!=getppid() || peer.uid!=0) return 4;
    if(imortal_runtime_guard_init() || imortal_filesystem_guard(-1) ||
       imortal_runtime_guard_check()) return 5;
    if(frame(fd,"I_MORTAL_DIAG_READY_V1")) return 6;
    char payload[64];
    union { struct cmsghdr align; unsigned char bytes[256]; } control;
    memset(&control,0,sizeof(control));
    struct iovec data={payload,sizeof(payload)};
    struct msghdr message={.msg_iov=&data,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
    ssize_t length=recvmsg(fd,&message,MSG_CMSG_CLOEXEC);
    int rejected=length<0 || (message.msg_flags&(MSG_TRUNC|MSG_CTRUNC));
    unsigned credentials=0;
    for(struct cmsghdr *item=CMSG_FIRSTHDR(&message);item;item=CMSG_NXTHDR(&message,item)) {
        if(item->cmsg_level==SOL_SOCKET && item->cmsg_type==SCM_CREDENTIALS && item->cmsg_len==CMSG_LEN(sizeof(struct ucred))) {
            struct ucred actual;memcpy(&actual,CMSG_DATA(item),sizeof(actual));
            if(++credentials!=1 || actual.pid!=peer.pid || actual.uid!=peer.uid || actual.gid!=peer.gid) rejected=1;
        } else {
            rejected=1;
            if(item->cmsg_level==SOL_SOCKET && item->cmsg_type==SCM_RIGHTS && item->cmsg_len>=CMSG_LEN(0)) {
                size_t count=(item->cmsg_len-CMSG_LEN(0))/sizeof(int);
                for(size_t i=0;i<count;++i) {
                    int unexpected;memcpy(&unexpected,(unsigned char *)CMSG_DATA(item)+i*sizeof(int),sizeof(unexpected));
                    if(unexpected>=0) close(unexpected); /* Never read or use received rights. */
                }
            }
        }
    }
    const char request[]="I_MORTAL_DIAG_PING_V1";
    if(credentials!=1 || length!=(ssize_t)(sizeof(request)-1) ||
       (length>=0 && length<=(ssize_t)sizeof(payload) && memcmp(payload,request,sizeof(request)-1))) rejected=1;
    if(imortal_runtime_guard_check()) return 7;
    if(rejected) return frame(fd,"I_MORTAL_DIAG_REJECT_V1") ? 8 : 20;
    return frame(fd,"I_MORTAL_DIAG_PONG_V1") ? 8 : 0;
}
