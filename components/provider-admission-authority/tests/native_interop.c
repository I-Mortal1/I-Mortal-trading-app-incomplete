#define _GNU_SOURCE
#include "provider_admission.h"
#include "runtime_guard.h"
#include <assert.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
static unsigned long long number(const unsigned char *p,unsigned bytes){unsigned long long n=0;for(unsigned i=0;i<bytes;i++)n=(n<<8)|p[i];return n;}
static int clock_port(uint64_t *now,void *context){(void)context;*now=1001;return 1;}
static int current(struct imortal_provider_authority a,struct imortal_provider_request q,void *context){(void)context;return a.role==q.role;}
struct consumption {int used,fd;pid_t parent;uid_t uid;};
static void put(unsigned char *p,uint64_t n,unsigned bytes){for(unsigned i=0;i<bytes;i++)p[bytes-i-1]=(unsigned char)(n>>(8*i));}
static int consume(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t expires,void *context){
    struct consumption *c=context;assert(a.role==1&&b.role==2&&expires==1015);
    if(c->fd<3){if(c->used)return 0;c->used=1;return 1;}
    unsigned char packet[296];memcpy(packet,"IMPAC001",8);put(packet+8,expires,8);struct imortal_provider_request pair[2]={a,b};
    for(unsigned i=0;i<2;i++){unsigned char *p=packet+16+140*i;put(p,pair[i].role,4);memcpy(p+4,pair[i].workload,32);memcpy(p+36,pair[i].role_binding,32);memcpy(p+68,pair[i].channel_digest,32);memcpy(p+100,pair[i].nonce,32);put(p+132,pair[i].started_at,8);}
    if(send(c->fd,packet,sizeof(packet),MSG_NOSIGNAL)!=(ssize_t)sizeof(packet))return 0;
    unsigned char result[2]={0};struct iovec io={result,sizeof(result)};union {struct cmsghdr align;unsigned char bytes[256];} ancillary={0};struct msghdr message={.msg_iov=&io,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=sizeof(ancillary.bytes)};
    ssize_t n=recvmsg(c->fd,&message,MSG_CMSG_CLOEXEC);if(n<0)return 0;unsigned credentials=0;int bad=0;
    for(struct cmsghdr *h=CMSG_FIRSTHDR(&message);h;h=CMSG_NXTHDR(&message,h)){
        if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_CREDENTIALS&&h->cmsg_len==CMSG_LEN(sizeof(struct ucred))){struct ucred sender;memcpy(&sender,CMSG_DATA(h),sizeof(sender));credentials++;if(sender.pid!=c->parent||sender.uid!=c->uid)bad=1;}
        else if(h->cmsg_level==SOL_SOCKET&&h->cmsg_type==SCM_RIGHTS&&h->cmsg_len>=CMSG_LEN(0)){size_t count=(h->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int*)CMSG_DATA(h);for(size_t i=0;i<count;i++)close(fds[i]);bad=1;}
        else bad=1;
    }
    if(n!=1||message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||credentials!=1||bad||result[0]>1)return 0;
    if(result[0])c->used=1;
    return result[0];
}
int main(int argc,char **argv){
    assert(argc==2||argc==3);unsigned char bytes[1024];FILE *file=fopen(argv[1],"rb");assert(file);size_t length=fread(bytes,1,sizeof(bytes),file);assert(!ferror(file)&&feof(file)&&!fclose(file));assert(length>8&&!memcmp(bytes,"IMPAFX01",8));size_t at=8;
    struct imortal_provider_authority a[2]={{0}};struct imortal_provider_request q[2]={{0}};struct imortal_provider_receipt r[2]={{0}};
    for(unsigned i=0;i<2;i++){assert(at+2<=length);size_t n=(size_t)number(bytes+at,2);at+=2;assert(n&&n<=128&&at+n<=length);memcpy(a[i].public_key_der,bytes+at,n);a[i].public_key_length=n;assert(SHA256(bytes+at,n,a[i].fingerprint));at+=n;}
    for(unsigned i=0;i<2;i++){assert(at+188<=length);const unsigned char *p=bytes+at;assert(!memcmp(p,"IMPAQ001",8));a[i].role=q[i].role=(unsigned)number(p+8,4);a[i].version=number(p+12,8);assert(!memcmp(a[i].fingerprint,p+20,32));memcpy(q[i].workload,p+52,32);memcpy(q[i].role_binding,p+84,32);memcpy(q[i].channel_digest,p+116,32);memcpy(q[i].nonce,p+148,32);q[i].started_at=number(p+180,8);at+=188;}
    for(unsigned i=0;i<2;i++){assert(at+96<=length);const unsigned char *p=bytes+at;assert(!memcmp(p,"IMPA0001",8)&&number(p+8,4)==i+1);r[i].approved=(unsigned)number(p+12,4);r[i].issued_at=number(p+16,8);r[i].expires_at=number(p+24,8);memcpy(r[i].signature,p+32,64);at+=96;}
    assert(at==length);struct consumption used={.fd=argc==3?atoi(argv[2]):-1,.parent=getppid(),.uid=geteuid()};if(argc==3)assert(used.fd>=3&&!fcntl(used.fd,F_SETFD,FD_CLOEXEC));assert(!imortal_provider_admission_verify(a,q,r,clock_port,current,consume,&used));assert(!imortal_runtime_guard_init());assert(imortal_provider_admission_verify(a,q,r,clock_port,current,consume,&used));assert(!imortal_provider_admission_verify(a,q,r,clock_port,current,consume,&used));used.used=0;r[0].signature[0]^=1;assert(!imortal_provider_admission_verify(a,q,r,clock_port,current,consume,&used)&&!used.used);
    puts("4 Python-issuer/native-verifier cases passed: guard, valid, replay, tampering");return 0;
}
