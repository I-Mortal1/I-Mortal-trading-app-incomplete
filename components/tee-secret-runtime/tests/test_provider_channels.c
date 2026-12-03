#define _GNU_SOURCE
#include "provider_channels.h"
#include <assert.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
static void configure(int fd){
    int enabled=1;struct timeval value={1,0};
    assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled)));
    assert(!setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&value,sizeof(value)));
    assert(!setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&value,sizeof(value)));
}
int main(void){
    assert(geteuid()!=0);
    const char *cases[]={"valid","role","partial","creator-pid","creator-uid","passcred","cloexec","timeout","file","stream","alias","control-alias","zero-workload","duplicate-binding","self-actor","root-actor","nonblocking"};
    for(unsigned mode=0;mode<sizeof(cases)/sizeof(cases[0]);mode++){
        int control[2],pairs[2][2];pid_t actors[2];
        assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,control));
        struct imortal_provider_channels profile={.version=1,.count=2};memset(profile.workload_binding,1,32);
        for(unsigned i=0;i<2;i++){
            assert(!socketpair(AF_UNIX,(mode==9&&i==1?SOCK_STREAM:SOCK_SEQPACKET)|SOCK_CLOEXEC,0,pairs[i]));
            configure(pairs[i][0]);configure(pairs[i][1]);
            pid_t owner=getpid();actors[i]=fork();assert(actors[i]>=0);
            if(!actors[i]){if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=owner)_exit(2);for(;;)pause();}
            profile.channels[i]=(struct imortal_provider_channel){.role=i+1,.timeout_ms=1000,.descriptor=pairs[i][0],.actor_pid=actors[i],.actor_uid=geteuid(),.creator_pid=getpid(),.creator_uid=geteuid()};
            memset(profile.channels[i].role_binding,(int)i+2,32);
        }
        int extra=-1;
        switch(mode){
        case 1:profile.channels[1].role=99;break;
        case 2:profile.count=1;break;
        case 3:profile.channels[1].creator_pid++;break;
        case 4:profile.channels[1].creator_uid++;break;
        case 5:{int off=0;assert(!setsockopt(pairs[1][0],SOL_SOCKET,SO_PASSCRED,&off,sizeof(off)));break;}
        case 6:assert(!fcntl(pairs[1][0],F_SETFD,0));break;
        case 7:profile.channels[1].timeout_ms=7001;break;
        case 8:extra=open("/dev/null",O_RDWR|O_CLOEXEC);assert(extra>=3);profile.channels[1].descriptor=extra;break;
        case 10:extra=dup(pairs[0][0]);assert(extra>=3);assert(!fcntl(extra,F_SETFD,FD_CLOEXEC));profile.channels[1].descriptor=extra;break;
        case 11:extra=dup(control[0]);assert(extra>=3);assert(!fcntl(extra,F_SETFD,FD_CLOEXEC));profile.channels[1].descriptor=extra;break;
        case 12:memset(profile.workload_binding,0,32);break;
        case 13:memcpy(profile.channels[1].role_binding,profile.channels[0].role_binding,32);break;
        case 14:profile.channels[1].actor_pid=getpid();break;
        case 15:profile.channels[1].actor_uid=0;break;
        case 16:assert(!fcntl(pairs[1][0],F_SETFL,O_NONBLOCK));break;
        default:break;
        }
        assert(imortal_provider_channels_check(&profile,control[0],-1)==(mode? -1:0));
        for(unsigned i=0;i<2;i++){assert(!kill(actors[i],SIGTERM));int status;assert(waitpid(actors[i],&status,0)==actors[i]);close(pairs[i][0]);close(pairs[i][1]);}
        close(control[0]);close(control[1]);if(extra>=0)close(extra);
        printf("provider-channel-%s-%s\n",cases[mode],mode?"denied":"shape-validated-not-authorized");
    }
    assert(imortal_provider_channels_check(NULL,-1,-1)==-1);
    return 0;
}
