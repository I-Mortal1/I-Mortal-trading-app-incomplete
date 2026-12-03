#define _GNU_SOURCE
#include "../provider_factory.h"
#include "../provider_group.h"
#include "../provider_watchdog.h"
#include <signal.h>
#include <errno.h>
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
#include <sys/stat.h>
static int monotonic_shift;
static int failed_send_fd=-1;
ssize_t __real_send(int,const void *,size_t,int);
ssize_t __wrap_send(int fd,const void *data,size_t length,int flags){if(fd==failed_send_fd){errno=EPIPE;return -1;}return __real_send(fd,data,length,flags);}
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t kind,struct timespec *value){int result=__real_clock_gettime(kind,value);if(!result&&kind==CLOCK_MONOTONIC)value->tv_sec+=monotonic_shift;return result;}
struct fixture {unsigned mode,calls,clocks,used;int fd;struct imortal_provider_channels *profile;struct imortal_provider_authority *authorities;struct imortal_provider_request *requests;};
static int clock_port(uint64_t *now,void *v){struct fixture *f=v;f->clocks++;*now=f->mode==9?1010:1001;if(f->clocks>1){if(f->mode==10)*now=1000;if(f->mode==11)*now=1011;}return 1;}
static int current_port(struct imortal_provider_authority a,struct imortal_provider_request q,void *v){
    struct fixture *f=v;assert(a.role==q.role);f->calls++;
    if(f->mode==18){f->profile->workload_binding[0]^=1;f->authorities[0].public_key_der[0]^=1;f->requests[0].nonce[0]^=1;}
    if(f->mode==29)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=3);
    if(f->mode==19){struct timeval t={2,0};assert(!setsockopt(f->fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));}
    if(f->mode==24)monotonic_shift=16;
    if(f->mode==25)monotonic_shift=-16;
    return !(f->mode==5||(f->mode==6&&f->calls==6));
}
static int consume_port(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t expiry,void *v){struct fixture *f=v;assert(a.role==1&&b.role==2&&expiry==1010);if(f->mode==7||f->used)return 0;f->used=1;return 1;}
static void pair(int fds[2]){assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,fds));for(unsigned i=0;i<2;i++){int on=1;struct timeval t={1,0};assert(!setsockopt(fds[i],SOL_SOCKET,SO_PASSCRED,&on,sizeof(on)));assert(!setsockopt(fds[i],SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(fds[i],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}}
static void read_bytes(int fd,unsigned char *frame,size_t length){size_t n=0;while(n<length){ssize_t got=read(fd,frame+n,length-n);assert(got>0);n+=(size_t)got;}}
struct child_fixture {
    unsigned mode;int (*channels)[2],(*pipes)[2],*control;
    struct imortal_provider_channels profile;
    int store,replacement;char (*store_paths)[64];
};
static int parent_prepare(unsigned phase,const struct imortal_provider_child children[3],void *context){
    struct child_fixture *input=context;
    if(phase==IMORTAL_PROVIDER_PEERS_KNOWN){
        assert(children[0].pid>0&&children[1].pid>0&&children[0].pid!=children[1].pid&&children[2].pid==-1);
        for(unsigned i=0;i<2;i++)input->profile.channels[i].actor_pid=children[i].pid;
        return 1;
    }
    assert(phase==IMORTAL_PROVIDER_ALL_CHILDREN_KNOWN&&children[2].pid>0);
    for(unsigned i=0;i<2;i++){
        assert(!close(input->channels[i][0]));assert(!close(input->channels[i][1]));
        assert(!close(input->pipes[i][0]));assert(!close(input->pipes[i][1]));
    }
    if(input->store>=0)assert(!close(input->store));
    if(input->replacement>=0)assert(!close(input->replacement));
    return 1;
}
static int sender_child(void *context,unsigned i){
    struct child_fixture *input=context;unsigned mode=input->mode;
    int (*channels)[2]=input->channels,(*pipes)[2]=input->pipes,*control=input->control;
    close(control[0]);close(control[1]);
    for(unsigned j=0;j<2;j++){close(channels[j][0]);close(pipes[j][1]);if(j!=i){close(channels[j][1]);close(pipes[j][0]);}}
    if(input->store>=0)close(input->store);
    if(input->replacement>=0)close(input->replacement);
    unsigned char expected[188],request[189],frame[96];read_bytes(pipes[i][0],expected,188);read_bytes(pipes[i][0],frame,96);
    ssize_t received=recv(channels[i][1],request,sizeof(request),0);
    if(received==0){close(channels[i][1]);close(pipes[i][0]);return 1;}
    assert(received==188&&!memcmp(request,expected,188));
    if(!(mode==20&&i==1)){
        ssize_t length=mode==22&&i==0?95:96;ssize_t sent=send(channels[i][1],frame,(size_t)length,MSG_NOSIGNAL);
        if(sent<0&&errno==EPIPE&&mode!=0&&mode!=18&&mode!=34){close(channels[i][1]);close(pipes[i][0]);return 1;}
        assert(sent==length);
    }
    close(channels[i][1]);close(pipes[i][0]);return 1;
}
static int sender_registry(void *context){return sender_child(context,0);}
static int sender_release(void *context){return sender_child(context,1);}
static int admission_child(void *context){
    struct child_fixture *input=context;unsigned mode=input->mode;
    int (*channels)[2]=input->channels,(*pipes)[2]=input->pipes,*control=input->control;
    struct imortal_provider_channels profile=input->profile;
    int store=input->store,replacement=input->replacement;char (*store_paths)[64]=input->store_paths;
            for(unsigned i=0;i<2;i++){close(channels[i][1]);close(pipes[i][0]);}
            unsigned char nonce[32];memset(nonce,7,32);struct imortal_provider_request requests[2];assert(!imortal_provider_bound_requests(&profile,control[0],mode==41?-1:store,nonce,1000,requests));
            EVP_PKEY *keys[2];struct imortal_provider_authority authorities[2]={{0}};
            for(unsigned i=0;i<2;i++){keys[i]=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");assert(keys[i]);authorities[i].role=i+1;authorities[i].version=7;unsigned char *p=authorities[i].public_key_der;int length=i2d_PUBKEY(keys[i],&p);assert(length>0&&length<=128);authorities[i].public_key_length=(size_t)length;assert(SHA256(authorities[i].public_key_der,(size_t)length,authorities[i].fingerprint));}
            if(mode==4){authorities[1]=authorities[0];authorities[1].role=2;}
            if(mode==30)memset(authorities[1].fingerprint,0,32);
            if(mode==31)authorities[1].version=0;
            for(unsigned i=0;i<2;i++){
                struct imortal_provider_receipt receipt={.approved=1,.issued_at=1000,.expires_at=1010};struct imortal_provider_request signed_request=requests[i];
                if(mode==3&&i==0)signed_request.channel_digest[0]^=1;
                sign_fixture(mode==4?keys[0]:keys[i],authorities[i],signed_request,&receipt);
                if((mode==1&&i==0)||(mode==2&&i==1))receipt.signature[0]^=1;
                unsigned char frame[96]={0};memcpy(frame,"IMPA0001",8);be(frame+8,i+1,4);be(frame+12,receipt.approved,4);be(frame+16,receipt.issued_at,8);be(frame+24,receipt.expires_at,8);memcpy(frame+32,receipt.signature,64);
                if((mode==12&&i==0)||(mode==23&&i==1))be(frame+8,i==0?2:1,4);
                if(mode==21&&i==0)frame[0]^=1;
                unsigned char expected[188]={0};memcpy(expected,"IMPAQ001",8);be(expected+8,requests[i].role,4);be(expected+12,authorities[i].version,8);memcpy(expected+20,authorities[i].fingerprint,32);memcpy(expected+52,requests[i].workload,32);memcpy(expected+84,requests[i].role_binding,32);memcpy(expected+116,requests[i].channel_digest,32);memcpy(expected+148,requests[i].nonce,32);be(expected+180,requests[i].started_at,8);
                assert(write(pipes[i][1],expected,188)==188);
                assert(write(pipes[i][1],frame,96)==96);close(pipes[i][1]);
            }
            for(unsigned i=0;i<2;i++)EVP_PKEY_free(keys[i]);
            close(control[1]);
            if(mode!=16){int blackhole=open("/dev/null",O_RDWR|O_CLOEXEC);assert(blackhole>=3);for(int fd=0;fd<3;fd++)assert(dup2(blackhole,fd)==fd);close(blackhole);}
            if(mode==26)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=3);
            if(mode==27)assert(dup(control[0])>=3);
            if(mode==28)profile.version=2;
            if(mode==32)requests[1].channel_digest[0]^=1;
            if(mode==33)failed_send_fd=channels[1][0];
            if(mode==35){assert(dup2(replacement,store)==store);assert(!fcntl(store,F_SETFD,FD_CLOEXEC));close(replacement);}
            if(mode==36)assert(!fcntl(store,F_SETFD,0));
            if(mode==37){close(store);store=open(store_paths[0],O_PATH|O_DIRECTORY|O_CLOEXEC);assert(store>=3);}
            if(mode==38)assert(!fchmod(store,0755));
            if(mode==39)close(store);
            if(mode==40)assert(dup(store)>=3);
            if(mode==42)assert(!fcntl(store,F_SETFL,O_NONBLOCK));
            struct fixture f={.mode=mode,.fd=channels[0][0],.profile=&profile,.authorities=authorities,.requests=requests,.used=mode==8};struct imortal_provider_factory_state operation={0};
            int accepted=imortal_provider_factory_admit(&operation,&profile,control[0],store,authorities,requests,mode==13?NULL:clock_port,mode==14?NULL:current_port,mode==15?NULL:consume_port,&f);
            assert(accepted==(mode==0||mode==18||mode==34));assert(operation.used==1);if(accepted)assert(operation.operation.state==2);
            if(accepted||mode==6||mode==19||mode==29)assert(f.used==1);
            assert(!imortal_provider_factory_admit(&operation,NULL,-1,-1,NULL,NULL,NULL,NULL,NULL,NULL));
            assert(!imortal_provider_factory_admit(NULL,NULL,-1,-1,NULL,NULL,NULL,NULL,NULL,NULL));return 1;
}
int main(void){
    for(int fd=3;fd<256;fd++)close(fd);
    assert(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
    setbuf(stdout,NULL);struct rlimit core={0,0};assert(!setrlimit(RLIMIT_CORE,&core));assert(geteuid()!=0);
    const char *labels[]={"valid","first-signature","second-signature","signed-wrong-channel","same-authority-key","revoked","late-revocation","consume-denied","replayed-nonce","expired","clock-rollback","clock-advance","wrong-frame-role","missing-clock","missing-current","missing-consume","non-null-standard-streams","wrong-sender-uid","immutable-inputs","post-verify-channel-change","missing-second-receipt","bad-magic","short-frame","cross-role-frame","monotonic-deadline","monotonic-rollback","undeclared-file","undeclared-alias","invalid-profile","callback-added-handle","zero-authority-fingerprint","zero-authority-version","request-channel-mismatch","partial-send-failure","store-valid","store-replaced","store-inheritable","store-path-only","store-permissions","store-closed","store-undeclared-alias","store-omitted-from-request","store-nonblocking"};
    for(unsigned mode=0;mode<43;mode++){
        int control[2],channels[2][2],pipes[2][2];pair(control);for(unsigned i=0;i<2;i++){pair(channels[i]);assert(!pipe2(pipes[i],O_CLOEXEC));}
        struct imortal_provider_channels profile={.version=1,.count=2};memset(profile.workload_binding,1,32);
        for(unsigned i=0;i<2;i++){
            profile.channels[i]=(struct imortal_provider_channel){.role=i+1,.timeout_ms=1000,.descriptor=channels[i][0],.actor_uid=geteuid(),.creator_pid=getpid(),.creator_uid=geteuid()};
            memset(profile.channels[i].role_binding,(int)i+2,32);
        }
        if(mode==17)profile.channels[0].actor_uid++;
        char store_paths[2][64]={{0}};int store=-1,replacement=-1;
        if(mode>=34){
            strcpy(store_paths[0],"/tmp/imortal-provider-store-XXXXXX");assert(mkdtemp(store_paths[0]));
            store=open(store_paths[0],O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(store>=3);
            if(mode==35){strcpy(store_paths[1],"/tmp/imortal-provider-store-XXXXXX");assert(mkdtemp(store_paths[1]));replacement=open(store_paths[1],O_RDONLY|O_DIRECTORY|O_CLOEXEC);assert(replacement>=3);}
        }
        struct child_fixture input={.mode=mode,.channels=channels,.pipes=pipes,.control=control,.profile=profile,.store=store,.replacement=replacement,.store_paths=store_paths};
        struct imortal_provider_group supervised={0};int (*entries[3])(void *)={sender_registry,sender_release,admission_child};
        assert(imortal_provider_group_supervise(&supervised,1000,entries,parent_prepare,&input));
        assert(supervised.completed);
        for(unsigned i=0;i<3;i++)assert(supervised.retirement[i].reaped&&supervised.children[i].pidfd==-1&&supervised.children[i].bootstrap==-1);
        close(control[0]);close(control[1]);if(mode>=34){assert(!rmdir(store_paths[0]));if(mode==35)assert(!rmdir(store_paths[1]));}printf("provider-factory-%s-passed\n",labels[mode]);
    }
    return 0;
}
