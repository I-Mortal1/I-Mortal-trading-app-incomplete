#define _GNU_SOURCE
#include "../provider_binding.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <unistd.h>
static void pair(int fds[2]){assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,fds));for(unsigned i=0;i<2;i++){int yes=1;struct timeval t={1,0};assert(!setsockopt(fds[i],SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));assert(!setsockopt(fds[i],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(fds[i],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}}
int main(void){
    struct rlimit limit={0,0};assert(!setrlimit(RLIMIT_CORE,&limit));
    assert(geteuid()!=0);int control[2],channels[2][2],other[2];pair(control);pair(other);pair(channels[0]);pair(channels[1]);
    struct imortal_provider_channels p={.version=1,.count=2};memset(p.workload_binding,1,32);
    /* Declared actors are intentionally unverified metadata in this shape test. */
    for(unsigned i=0;i<2;i++){p.channels[i]=(struct imortal_provider_channel){.role=i+1,.timeout_ms=1000,.descriptor=channels[i][0],.actor_pid=getpid()+100+(int)i,.creator_pid=getpid(),.actor_uid=geteuid(),.creator_uid=geteuid()};memset(p.channels[i].role_binding,(int)i+2,32);}
    unsigned char original[2][32],next[2][32],zero[2][32]={{0}};assert(!imortal_provider_channel_bindings(&p,control[0],-1,original));assert(memcmp(original[0],original[1],32));
    assert(!imortal_provider_channel_bindings(&p,control[0],-1,next)&&!memcmp(original,next,64));
    int alias=fcntl(channels[0][0],F_DUPFD_CLOEXEC,3);assert(alias>=3);p.channels[0].descriptor=alias;assert(!imortal_provider_channel_bindings(&p,control[0],-1,next)&&!memcmp(original,next,64));close(alias);p.channels[0].descriptor=channels[0][0];
    assert(!imortal_provider_channel_bindings(&p,other[0],-1,next)&&memcmp(original,next,64));
    p.channels[0].descriptor=other[0];assert(!imortal_provider_channel_bindings(&p,control[0],-1,next)&&memcmp(original[0],next[0],32));p.channels[0].descriptor=channels[0][0];
    p.workload_binding[0]^=1;assert(!imortal_provider_channel_bindings(&p,control[0],-1,next)&&memcmp(original,next,64));p.workload_binding[0]^=1;
    p.channels[0].role_binding[0]^=1;assert(!imortal_provider_channel_bindings(&p,control[0],-1,next)&&memcmp(original[0],next[0],32));p.channels[0].role_binding[0]^=1;
    p.channels[0].actor_pid+=10;assert(!imortal_provider_channel_bindings(&p,control[0],-1,next)&&memcmp(original[0],next[0],32));p.channels[0].actor_pid-=10;
    p.channels[0].creator_pid++;assert(imortal_provider_channel_bindings(&p,control[0],-1,next)==-1&&!memcmp(next,zero,64));p.channels[0].creator_pid--;
    p.channels[0].descriptor=control[0];assert(imortal_provider_channel_bindings(&p,control[0],-1,next)==-1&&!memcmp(next,zero,64));p.channels[0].descriptor=channels[0][0];
    assert(imortal_provider_channel_bindings(NULL,control[0],-1,next)==-1&&!memcmp(next,zero,64));assert(imortal_provider_channel_bindings(&p,control[0],-1,NULL)==-1);
    struct imortal_provider_request requests[2],empty[2]={{0}};unsigned char nonce[32];memset(nonce,7,32);
    assert(!imortal_provider_bound_requests(&p,control[0],-1,nonce,1000,requests));
    for(unsigned i=0;i<2;i++)assert(requests[i].role==i+1&&requests[i].started_at==1000&&!memcmp(requests[i].workload,p.workload_binding,32)&&!memcmp(requests[i].role_binding,p.channels[i].role_binding,32)&&!memcmp(requests[i].channel_digest,original[i],32)&&!memcmp(requests[i].nonce,nonce,32));
    memset(nonce,0,32);assert(imortal_provider_bound_requests(&p,control[0],-1,nonce,1000,requests)==-1&&!memcmp(requests,empty,sizeof(empty)));
    nonce[0]=1;assert(imortal_provider_bound_requests(&p,control[0],-1,nonce,UINT64_MAX,requests)==-1&&!memcmp(requests,empty,sizeof(empty)));
    assert(imortal_provider_bound_requests(&p,control[0],-1,NULL,1000,requests)==-1&&!memcmp(requests,empty,sizeof(empty)));
    for(unsigned i=0;i<2;i++){close(channels[i][0]);close(channels[i][1]);}close(control[0]);close(control[1]);close(other[0]);close(other[1]);puts("16 kernel channel binding/request scenarios passed; metadata is not authorization");return 0;
}
