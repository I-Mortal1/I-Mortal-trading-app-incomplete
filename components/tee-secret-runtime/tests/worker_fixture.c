#define _GNU_SOURCE
#include "../worker.h"
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "filesystem_probe.h"

/* TEST ONLY. Never package this synthetic authority as a production worker. */
static int authority(enum imortal_engine_phase phase,struct imortal_engine_operation op,void *unused) {
    assert_filesystem_confined();
    (void)phase;(void)unused;
    static const unsigned char empty[32];
    return memcmp(op.scope_digest,empty,32)!=0 && memcmp(op.authorization_digest,empty,32)!=0;
}
int main(int argc,char **argv) {
    prepare_filesystem_probe();
    if(argc!=2)return 2;
    char *end=NULL;long descriptor=strtol(argv[1],&end,10);
    if(!end || *end || descriptor<3 || descriptor>1024)return 2;
    struct ucred peer;socklen_t size=sizeof(peer);
    if(getsockopt((int)descriptor,SOL_SOCKET,SO_PEERCRED,&peer,&size)!=0)return 2;
    struct imortal_worker_config config={.client_pid=peer.pid,.client_uid=peer.uid};
    memset(config.engine_binding,0xee,32);memset(config.bootstrap_operation,0xbb,32);memset(config.bootstrap_authorization,0xaa,32);
    return imortal_ed25519_worker_run((int)descriptor,&config,authority,NULL)==0?0:2;
}
