#define _GNU_SOURCE
#include "../provider_operation.h"
#include "../runtime_guard.h"
#include "provider_sign_fixture.h"
#include <fcntl.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int monotonic_shift;
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t kind,struct timespec *value){int result=__real_clock_gettime(kind,value);if(!result&&kind==CLOCK_MONOTONIC)value->tv_sec+=monotonic_shift;return result;}
struct fixture {unsigned mode,calls,clocks,used;int fd;struct imortal_provider_channels *profile;struct imortal_provider_authority *authorities;struct imortal_provider_request *requests;};
static int clock_port(uint64_t *now,void *v){struct fixture *f=v;f->clocks++;*now=f->mode==9?1010:1001;if(f->clocks>1){if(f->mode==10)*now=1000;if(f->mode==11)*now=1011;}return 1;}
static int current_port(struct imortal_provider_authority a,struct imortal_provider_request q,void *v){
    struct fixture *f=v;assert(a.role==q.role);f->calls++;
    if(f->mode==18){f->profile->workload_binding[0]^=1;f->authorities[0].public_key_der[0]^=1;f->requests[0].nonce[0]^=1;}
    if(f->mode==19){struct timeval t={2,0};assert(!setsockopt(f->fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));}
    if(f->mode==24)monotonic_shift=16;
    if(f->mode==25)monotonic_shift=-16;
    return !(f->mode==5||(f->mode==6&&f->calls==6));
}
static int consume_port(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t expiry,void *v){struct fixture *f=v;assert(a.role==1&&b.role==2&&expiry==1010);if(f->mode==7||f->used)return 0;f->used=1;return 1;}
static void pair(int fds[2]){assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,fds));for(unsigned i=0;i<2;i++){int on=1;struct timeval t={1,0};assert(!setsockopt(fds[i],SOL_SOCKET,SO_PASSCRED,&on,sizeof(on)));assert(!setsockopt(fds[i],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(fds[i],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}}
static void read_frame(int fd,unsigned char frame[96]){size_t n=0;while(n<96){ssize_t got=read(fd,frame+n,96-n);assert(got>0);n+=(size_t)got;}}
int main(void){
    setbuf(stdout,NULL);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));assert(geteuid()!=0);
    const char *labels[]={"valid","first-signature","second-signature","signed-wrong-channel","same-authority-key","revoked","late-revocation","consume-denied","replayed-nonce","expired","clock-rollback","clock-advance","wrong-frame-role","missing-clock","missing-current","missing-consume","unguarded","wrong-sender-uid","immutable-inputs","post-verify-channel-change","missing-second-receipt","bad-magic","short-frame","cross-role-frame","monotonic-deadline","monotonic-rollback"};
    for(unsigned mode=0;mode<26;mode++){
        int control[2],channels[2][2],pipes[2][2];pair(control);for(unsigned i=0;i<2;i++){pair(channels[i]);assert(!pipe2(pipes[i],O_CLOEXEC));}
        struct imortal_provider_channels profile={.version=1,.count=2};memset(profile.workload_binding,1,32);pid_t senders[2];
        for(unsigned i=0;i<2;i++){
            senders[i]=fork();assert(senders[i]>=0);
            if(!senders[i]){
                close(control[0]);close(control[1]);for(unsigned j=0;j<2;j++){close(channels[j][0]);close(pipes[j][1]);if(j!=i){close(channels[j][1]);close(pipes[j][0]);}}
                unsigned char frame[96];read_frame(pipes[i][0],frame);
                if(!(mode==20&&i==1))assert(send(channels[i][1],frame,mode==22&&i==0?95:96,MSG_NOSIGNAL)==(mode==22&&i==0?95:96));
                close(channels[i][1]);close(pipes[i][0]);_exit(0);
            }
            profile.channels[i]=(struct imortal_provider_channel){.role=i+1,.timeout_ms=1000,.descriptor=channels[i][0],.actor_pid=senders[i],.actor_uid=geteuid(),.creator_pid=getpid(),.creator_uid=geteuid()};memset(profile.channels[i].role_binding,(int)i+2,32);
        }
        if(mode==17)profile.channels[0].actor_uid++;
        pid_t worker=fork();assert(worker>=0);
        if(!worker){
            for(unsigned i=0;i<2;i++){close(channels[i][1]);close(pipes[i][0]);}
            unsigned char nonce[32];memset(nonce,7,32);struct imortal_provider_request requests[2];assert(!imortal_provider_bound_requests(&profile,control[0],-1,nonce,1000,requests));
            EVP_PKEY *keys[2];struct imortal_provider_authority authorities[2]={{0}};
            for(unsigned i=0;i<2;i++){keys[i]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(keys[i]);authorities[i].role=i+1;authorities[i].version=7;unsigned char *p=authorities[i].public_key_der;int length=i2d_PUBKEY(keys[i],&p);assert(length>0&&length<=128);authorities[i].public_key_length=(size_t)length;assert(SHA256(authorities[i].public_key_der,(size_t)length,authorities[i].fingerprint));}
            if(mode==4){authorities[1]=authorities[0];authorities[1].role=2;}
            for(unsigned i=0;i<2;i++){
                struct imortal_provider_receipt receipt={.approved=1,.issued_at=1000,.expires_at=1010};struct imortal_provider_request signed_request=requests[i];
                if(mode==3&&i==0)signed_request.channel_digest[0]^=1;
                sign_fixture(mode==4?keys[0]:keys[i],authorities[i],signed_request,&receipt);
                if((mode==1&&i==0)||(mode==2&&i==1))receipt.signature[0]^=1;
                unsigned char frame[96]={0};memcpy(frame,"IMPA0001",8);be(frame+8,i+1,4);be(frame+12,receipt.approved,4);be(frame+16,receipt.issued_at,8);be(frame+24,receipt.expires_at,8);memcpy(frame+32,receipt.signature,64);
                if((mode==12&&i==0)||(mode==23&&i==1))be(frame+8,i==0?2:1,4);
                if(mode==21&&i==0)frame[0]^=1;
                assert(write(pipes[i][1],frame,96)==96);close(pipes[i][1]);
            }
            for(unsigned i=0;i<2;i++)EVP_PKEY_free(keys[i]);
            if(mode!=16)assert(!imortal_runtime_guard_init());
            struct fixture f={.mode=mode,.fd=channels[0][0],.profile=&profile,.authorities=authorities,.requests=requests,.used=mode==8};struct imortal_provider_operation operation={0};
            int accepted=imortal_provider_operation_run(&operation,&profile,control[0],-1,authorities,requests,mode==13?NULL:clock_port,mode==14?NULL:current_port,mode==15?NULL:consume_port,&f);
            assert(accepted==(mode==0||mode==18));assert(operation.state==(accepted?2u:1u));
            if(accepted||mode==6||mode==19)assert(f.used==1);
            assert(!imortal_provider_operation_run(&operation,NULL,-1,-1,NULL,NULL,NULL,NULL,NULL,NULL));
            assert(!imortal_provider_operation_run(NULL,NULL,-1,-1,NULL,NULL,NULL,NULL,NULL,NULL));_exit(0);
        }
        for(unsigned i=0;i<2;i++){close(channels[i][1]);close(pipes[i][0]);close(pipes[i][1]);}
        int status;assert(waitpid(worker,&status,0)==worker&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
        for(unsigned i=0;i<2;i++){assert(waitpid(senders[i],&status,0)==senders[i]&&WIFEXITED(status)&&WEXITSTATUS(status)==0);close(channels[i][0]);}close(control[0]);close(control[1]);printf("provider-operation-%s-passed\n",labels[mode]);
    }
    return 0;
}
