#define _GNU_SOURCE
#include "../registry_ipc.h"
#include "../runtime_guard.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
/* Native public-data fixture only. No wallet, wrapping master or TLS key. */
int main(int argc,char **argv){
    if(argc!=5)return 2;
    int fd=atoi(argv[1]),mode=atoi(argv[4]);pid_t actor=(pid_t)atoi(argv[2]),creator=(pid_t)atoi(argv[3]);
    assert(fd>=3&&actor>0&&creator>0&&mode>=0&&mode<=5);assert(!imortal_runtime_guard_init());
    unsigned char request[2048],output[1024];size_t length=0;
    while(length<sizeof(request)){
        ssize_t n=read(STDIN_FILENO,request+length,sizeof(request)-length);
        if(n<0&&errno==EINTR)continue;
        assert(n>=0);if(!n)break;length+=(size_t)n;
    }
    assert(length&&length<sizeof(request));struct imortal_registry_ipc channel={0};
    if(mode==1)actor++;
    if(mode==2)creator++;
    int initialized=imortal_registry_ipc_init(&channel,fd,actor,geteuid(),creator,geteuid());
    if(mode==2){assert(!initialized);close(fd);return 0;}
    assert(initialized);size_t output_length=sizeof(output);
    int accepted=imortal_registry_ipc_exchange(request,length,output,&output_length,&channel);
    if(!mode){assert(accepted&&output_length==2&&!memcmp(output,"{}",2));assert(imortal_registry_ipc_close(&channel));}
    else {
        assert(!accepted&&!output_length&&channel.initialized==2);
        for(size_t i=0;i<sizeof(output);i++)assert(!output[i]);
        output_length=sizeof(output);assert(!imortal_registry_ipc_exchange(request,length,output,&output_length,&channel));
    }
    return 0;
}
