#define _GNU_SOURCE
/* Operator-only isolated lifecycle fixture. No transaction proofs/adoptions. */
#include "control_host_v2.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[size-1-i]=(uint8_t)(n>>(8*i));}
int main(int argc,char **argv){
 assert(argc==3);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<32);uint8_t wire[2528];FILE *f=fopen(argv[2],"rb");assert(f&&fread(wire,1,sizeof(wire),f)==sizeof(wire)&&fgetc(f)==EOF&&!fclose(f));
 int source=open("/dev/control-target",O_RDONLY|O_CLOEXEC),image=memfd_create("public-v2-control-elf",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(source==3&&image==4);
 uint8_t bytes[16384];ssize_t n;while((n=read(source,bytes,sizeof(bytes)))>0)assert(write(image,bytes,(size_t)n)==n);assert(!n&&dup3(image,8,O_CLOEXEC)==8);close(source);close(image);
 assert(!fcntl(8,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
 int peers[6];
 for(int fd=3;fd<=7;fd++){
  int pair[2],kind=(fd==5||fd==6)&&mode!=30?SOCK_STREAM:SOCK_SEQPACKET;assert(!socketpair(AF_UNIX,kind,0,pair)&&pair[0]==fd);int yes=1;if(kind==SOCK_SEQPACKET)assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
  peers[fd-3]=fcntl(pair[1],F_DUPFD_CLOEXEC,16);assert(peers[fd-3]>=16);close(pair[1]);struct stat st;assert(!fstat(fd,&st));uint8_t *out=wire+400+(fd-3)*96;
  put(out+4,kind==SOCK_STREAM?1:2,4);put(out+8,(uint64_t)getpid(),4);put(out+12,(uint64_t)getpid(),4);put(out+16,getuid(),4);put(out+20,getuid(),4);put(out+24,getgid(),4);put(out+28,getgid(),4);put(out+32,st.st_dev,8);put(out+40,st.st_ino,8);
 }
 int pair[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK,0,pair)&&pair[0]==9&&pair[1]==10);peers[5]=fcntl(pair[1],F_DUPFD_CLOEXEC,16);assert(peers[5]>=16&&dup2(pair[0],10)==10);close(pair[0]);
 int yes=1;struct timeval timeout={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));
 struct stat st;assert(!fstat(10,&st));put(wire+2428,(uint64_t)getpid(),4);put(wire+2432,getuid(),4);put(wire+2436,getgid(),4);put(wire+2440,st.st_dev,8);put(wire+2448,st.st_ino,8);if(mode==23)put(wire+2424,500,4);
 int config=memfd_create("public-v2-control-config",MFD_ALLOW_SEALING);assert(config==9&&write(9,wire,sizeof(wire))==(ssize_t)sizeof(wire));if(mode!=22)assert(!fcntl(9,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
 const unsigned fixture_modes[]={1,0,2,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,1,1,1,1,1,1,1,1,1,1,19,20,1,21};
 uint8_t authority[73];memcpy(authority,"IMCA0001",8);assert(SHA256(wire,sizeof(wire),authority+8));memcpy(authority+40,wire+16,32);authority[72]=(uint8_t)fixture_modes[mode];if(mode==24)authority[8]^=1;if(mode==25)authority[40]^=1;assert(send(peers[3],authority,sizeof(authority),MSG_NOSIGNAL)==73);
 struct imortal_control_bootstrap_v2 decoded;assert(imortal_control_bootstrap_v2_decode(wire,sizeof(wire),&decoded));struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");
 uint8_t projection[1296]={0},claim[352],packet[1336]={0};assert(imortal_receiver_control_encode(3,1,1015000,&decoded.base.claim,&ids,projection)&&imortal_receiver_principal_claim(&decoded.base.claim,claim));memcpy(packet,"IMPB0001",8);assert(SHA256(claim,sizeof(claim),packet+8));memcpy(packet+40,projection,sizeof(projection));assert(send(peers[4],packet,sizeof(packet),MSG_NOSIGNAL)==1336);
 uint8_t request[96]={0};memcpy(request,"IMLC0001",8);put(request+8,4,4);put(request+12,1,4);memcpy(request+16,decoded.base.claim.message.frame_sha256,32);memcpy(request+48,decoded.base.claim.message.request_id,16);memcpy(request+64,decoded.base.claim.channel_binding,32);assert(send(peers[1],request,sizeof(request),MSG_NOSIGNAL)==96);
 pid_t child=fork();assert(child>=0);
 if(!child){
  for(unsigned i=0;i<6;i++){close(peers[i]);}
  if(mode==20)close(10);
  if(mode==21)assert(open("/dev/null",O_RDONLY)==11);
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
  char *args[]={mode==19?"wrong-control":"imortal-native-control-v2",NULL};char *environment[]={"OPENSSL_CONF=/etc/imortal-openssl.cnf","OPENSSL_MODULES=/tmp/no-provider-modules",mode==18?"UNTRUSTED=public-canary":NULL,NULL};fexecve(8,args,environment);_exit(126);
 }
 for(int fd=3;fd<=10;fd++){close(fd);}
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status));int code=WEXITSTATUS(status),success=mode==0||mode==10||mode==15||mode==30;assert(code==(success?0:77));
 uint8_t report[8];ssize_t received=recv(peers[3],report,sizeof(report),MSG_DONTWAIT);int no_retirement=mode==12||mode==13||(mode>=18&&mode<=21);
 if(no_retirement)assert(received<=0);else{assert(received==8&&!memcmp(report,"IMHS",4)&&report[5]==1&&report[7]==0);if(success||mode==4||mode==5||mode==6||mode==17)assert(report[4]==1);}
 if(success){uint8_t reply[1112];assert(recv(peers[1],reply,sizeof(reply),MSG_DONTWAIT)==1112&&!memcmp(reply,"IMLR0001",8)&&reply[11]==4);}
 for(unsigned i=0;i<6;i++){close(peers[i]);}
 return 0;
}
