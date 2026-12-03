#define _GNU_SOURCE
/* Fixture ONLY: unsigned parent approval channel is NOT production admission. */
#include "control_bootstrap_input.h"
#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
struct fixture {uint8_t hash[32],policy[32];unsigned mode,calls;};
static int admitted(struct imortal_control_bootstrap config,const uint8_t digest[32],void *context){
 struct fixture *p=context;p->calls++;
 if(memcmp(config.policy_binding,p->policy,32)||memcmp(digest,p->hash,32))return 0;
 if(p->mode==0||(p->mode==2&&p->calls>1))return 0;
 if(p->mode==3)usleep(300000);
 return 1;
}
extern char **environ;
int main(int argc,char **argv){
 assert(argc==1&&!strcmp(argv[0],"imortal-native-control")&&fcntl(8,F_GETFD)==-1);
 unsigned count=0;for(char **p=environ;*p;p++){assert(!strcmp(*p,"OPENSSL_CONF=/etc/imortal-openssl.cnf")||!strcmp(*p,"OPENSSL_MODULES=/tmp/no-provider-modules"));count++;}assert(count==2);
 uint8_t wire[73];assert(recv(6,wire,sizeof(wire),MSG_DONTWAIT)==73&&!memcmp(wire,"IMCA0001",8));
 struct fixture fixture={.mode=wire[72]};memcpy(fixture.hash,wire+8,32);memcpy(fixture.policy,wire+40,32);
 struct imortal_control_bootstrap config;
 int accepted=imortal_control_bootstrap_input(fixture.hash,fixture.policy,admitted,&fixture,&config);
 assert(fcntl(9,F_GETFD)==-1);
 if(!accepted){struct imortal_control_bootstrap zero={0};assert(!memcmp(&config,&zero,sizeof(config)));return 77;}
 assert(fixture.calls==2&&config.policy_binding[0]==99);for(int fd=3;fd<=7;fd++)assert(fcntl(fd,F_GETFD)&FD_CLOEXEC);
 return 0;
}
