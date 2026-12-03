/* I_Mortal actual IPC framing checks; no receipt verification, provider or signer. */
#define _GNU_SOURCE
#include "../registry_ipc.h"
#include "../runtime_guard.h"
#include "../filesystem_guard.h"
#include "../descriptor_decimal.h"
#include <string.h>
#include <unistd.h>
static int short_capacity_checks(void) {
    const size_t capacities[]={0,1,8,1023};
    for(size_t index=0;index<sizeof(capacities)/sizeof(capacities[0]);++index) {
        unsigned char storage[1032];memset(storage,0xa7,sizeof(storage));
        size_t capacity=capacities[index],length=capacity;
        if(imortal_registry_ipc_exchange((const unsigned char*)"{}",2,storage+4,&length,NULL)!=0 || length) return 0;
        for(size_t i=0;i<sizeof(storage);++i) {
            unsigned char expected=(i>=4 && i<4+capacity)?0:0xa7;
            if(storage[i]!=expected) return 0;
        }
    }
    return 1;
}
int main(int argc,char **argv) {
    int fd,actor,creator,mode;
    if(argc!=5 || imortal_parse_descriptor_decimal(argv[1],&fd) ||
       imortal_parse_descriptor_decimal(argv[2],&actor) ||
       imortal_parse_descriptor_decimal(argv[3],&creator) ||
       imortal_parse_descriptor_decimal(argv[4],&mode) || mode>14) return 2;
    if(!short_capacity_checks()) return 3;
    if(mode==14) return 0;
    if(fd<3 || actor<=0 || creator<=0 || imortal_runtime_guard_null_standard_streams() ||
       imortal_runtime_guard_inherited_descriptors(&fd,1) || imortal_runtime_guard_init()) return 4;
    struct imortal_registry_ipc channel={0};
    pid_t expected_actor=(pid_t)(actor+(mode==9));
    uid_t expected_uid=geteuid()+(mode==10);
    int initialized=imortal_registry_ipc_init(&channel,fd,expected_actor,expected_uid,(pid_t)(creator+(mode==11)),0);
    if(mode==11) { close(fd);return initialized?5:0; }
    if(!initialized || imortal_filesystem_guard(-1)) return 6;
    unsigned char request[2049];memset(request,'X',sizeof(request));request[0]='{';request[1]='}';
    unsigned char output[1024];memset(output,0xa7,sizeof(output));size_t length=sizeof(output);
    if(mode==13) length=8;
    int accepted=imortal_registry_ipc_exchange(request,mode==12?sizeof(request):2,output,&length,&channel);
    if(mode==12 || mode==13) {
        if(accepted || length || channel.initialized!=1 || !imortal_registry_ipc_close(&channel)) return 7;
        return 0;
    }
    if(mode==0) {
        if(!accepted || length!=2 || memcmp(output,"{}",2) || !imortal_registry_ipc_close(&channel)) return 8;
        return 0;
    }
    if(accepted || length || channel.initialized!=2) return 9;
    for(size_t i=0;i<sizeof(output);++i) if(output[i]) return 10;
    length=sizeof(output);
    if(imortal_registry_ipc_exchange(request,2,output,&length,&channel) || length) return 11;
    return 0;
}
