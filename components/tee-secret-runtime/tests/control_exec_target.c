#define _GNU_SOURCE
/* Trusted test ELF only, NOT a production native-control host. */
#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
extern char **environ;
int main(int argc,char **argv){
 assert(argc==1&&!strcmp(argv[0],"imortal-native-control"));
 unsigned entries=0;for(char **p=environ;*p;p++){assert(!strcmp(*p,"OPENSSL_CONF=/etc/imortal-openssl.cnf")||!strcmp(*p,"OPENSSL_MODULES=/tmp/no-provider-modules"));entries++;}assert(entries==2);
 assert(fcntl(8,F_GETFD)==-1&&fcntl(9,F_GETFD)>=0);
 char bootstrap[64]={0};assert(pread(9,bootstrap,sizeof(bootstrap),0)==32&&!strcmp(bootstrap,"public-native-bootstrap-fixture"));close(9);
 for(int fd=3;fd<=7;fd++){
  assert(fcntl(fd,F_GETFD)==0);int type=0;socklen_t size=sizeof(type);assert(!getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size));
  assert(type==SOCK_SEQPACKET||((fd==5||fd==6)&&type==SOCK_STREAM));
  assert(!fcntl(fd,F_SETFD,FD_CLOEXEC));
 }
 for(int fd=8;fd<128;fd++)assert(fcntl(fd,F_GETFD)==-1);
 return 0;
}
