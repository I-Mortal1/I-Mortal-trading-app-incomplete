#define _GNU_SOURCE
#include "control_bootstrap_input_v2.h"
#include <sys/prctl.h>
#include <sys/time.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
struct fixture {unsigned mode,calls;uint8_t *hash,*policy;};
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[size-1-i]=(uint8_t)(n>>(i*8));}
static int current(struct imortal_control_bootstrap_v2 config,const uint8_t digest[32],void *context){
 struct fixture *f=context;f->calls++;assert(config.base.claim.message.account[0]==3);
 if(f->mode==12||(f->mode==13&&f->calls==2))return 0;
 if(f->mode==14&&f->calls==1){int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));assert(dup2(pair[0],5)==5);close(pair[0]);close(pair[1]);}
 if(f->mode==15&&f->calls==1){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=0&&dup2(fd,9)==9);if(fd!=9)close(fd);}
 if(f->mode==20)usleep(300000);
 if(f->mode==23){f->hash[0]^=1;f->policy[0]^=1;}
 if(f->mode==32)close(10);
 else if(f->mode==33){assert(fcntl(10,F_GETFD)>=0);int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));assert(dup2(pair[0],10)==10);close(pair[0]);close(pair[1]);}
 if(f->mode==34){struct timeval timeout={0,500000};assert(!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));}
 if(f->mode==35){int zero=0;assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&zero,sizeof(zero)));}
 if(f->mode==29)((uint8_t *)digest)[0]^=1;
 return 1;
}
int main(int argc,char **argv){
 assert(argc==3);unsigned mode=(unsigned)atoi(argv[2]);uint8_t wire[2528];FILE *file=fopen(argv[1],"rb");assert(file&&fread(wire,1,sizeof(wire),file)==sizeof(wire));assert(!fclose(file));
 int peers[6];
 for(int fd=3;fd<=7;fd++){
  int pair[2],type=fd==5?SOCK_STREAM:SOCK_SEQPACKET;assert(!socketpair(AF_UNIX,type,0,pair)&&pair[0]==fd);int yes=1;if(type==SOCK_SEQPACKET)assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
  peers[fd-3]=fcntl(pair[1],F_DUPFD_CLOEXEC,16);assert(peers[fd-3]>=16);close(pair[1]);
  struct stat st;assert(!fstat(fd,&st));uint8_t *slot=wire+400+(fd-3)*96;
  put(slot+8,(uint64_t)getpid(),4);put(slot+12,(uint64_t)getpid(),4);put(slot+16,getuid(),4);put(slot+20,getuid(),4);put(slot+24,getgid(),4);put(slot+28,getgid(),4);put(slot+32,st.st_dev,8);put(slot+40,st.st_ino,8);
 }

 int authority[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK,0,authority));assert(authority[0]==8&&authority[1]==9);assert(dup2(authority[0],10)==10);peers[5]=fcntl(authority[1],F_DUPFD_CLOEXEC,16);assert(peers[5]>=16);close(authority[0]);close(authority[1]);
 int one=1;assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));struct timeval timeout={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));
 struct stat authority_stat;assert(!fstat(10,&authority_stat));put(wire+2428,(uint64_t)getpid(),4);put(wire+2432,getuid(),4);put(wire+2436,getgid(),4);put(wire+2440,authority_stat.st_dev,8);put(wire+2448,authority_stat.st_ino,8);
 if(mode==39)wire[2431]^=1;
 if(mode==40)memcpy(wire+2440,wire+400+4*96+32,16);
 if(mode==41)memcpy(wire,"IMCF0001",8);
 if(mode==42)wire[2488]=1;
 if(mode==43)memset(wire+2456,0,32);
 if(mode==44)memset(wire+2424,0,4);
 if(mode==7)wire[411]^=1;
 if(mode==8)put(wire+400+2*96+4,2,4);
 if(mode==9)wire[447]^=1;
 if(mode==20)put(wire+8,250,4);
 if(mode==27)wire[12]=1;
 int source=mode==25?-1:memfd_create("public-config",MFD_ALLOW_SEALING);
 if(mode==25){FILE *tmp=tmpfile();assert(tmp);source=dup(fileno(tmp));assert(source>=8);fclose(tmp);}
 assert(source>=8);assert(write(source,wire,sizeof(wire))==(ssize_t)sizeof(wire));assert(dup2(source,9)==9);if(source!=9)close(source);
 if(mode==24)assert(!ftruncate(9,2527));
 int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
 if(mode!=3&&mode!=25)assert(!fcntl(9,F_ADD_SEALS,required));
 uint8_t hash[32],policy[32];assert(SHA256(wire,sizeof(wire),hash));memcpy(policy,wire+16,32);
 if(mode==1)hash[0]^=1;
 if(mode==2)policy[0]^=1;
 if(mode==28)memset(hash,0,32);
 if(mode==30)memset(policy,0,32);
 pid_t child=fork();assert(child>=0);
 if(child){for(int fd=3;fd<=10;fd++)close(fd);int status=0;pid_t got;do{got=waitpid(child,&status,0);}while(got<0&&errno==EINTR);assert(got==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);for(unsigned i=0;i<6;i++)close(peers[i]);return 0;}
 for(unsigned i=0;i<6;i++)if(mode!=26||i)close(peers[i]);
 if(mode==4)assert(!fcntl(9,F_SETFD,FD_CLOEXEC));
 if(mode==5)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)==8);
 if(mode==10){int no=0;assert(!setsockopt(4,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
 if(mode==11)close(6);
 if(mode==21)assert(!fcntl(3,F_SETFD,FD_CLOEXEC));
 if(mode==31||mode==38)close(10);
 if(mode==37)assert(!fcntl(10,F_SETFD,FD_CLOEXEC));
 if(mode!=36)assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));else assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==0);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
 if(mode==6)assert(dup2(3,1)==1);
 struct fixture f={mode,0,hash,policy};struct imortal_control_bootstrap_v2 result;memset(&result,0xa5,sizeof(result));
 int accepted=imortal_control_bootstrap_input_v2(mode==17?NULL:hash,mode==18?NULL:policy,mode==16?NULL:current,&f,mode==19?NULL:&result);
 assert(accepted==(mode==0||mode==22||mode==23));assert(fcntl(9,F_GETFD)==-1);
 if(accepted){assert(f.calls==2&&result.base.policy_binding[0]==99);for(int fd=3;fd<=7;fd++)assert(fcntl(fd,F_GETFD)&FD_CLOEXEC);assert(fcntl(10,F_GETFD)&FD_CLOEXEC);}
 else if(mode!=19){struct imortal_control_bootstrap_v2 zero={0};assert(!memcmp(&result,&zero,sizeof(result)));}
 if(mode==22){int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(fd>=8&&dup2(fd,9)==9);if(fd!=9)close(fd);assert(!imortal_control_bootstrap_input_v2(hash,policy,current,&f,&result)&&fcntl(9,F_GETFD)>=0);close(9);}
 _exit(0);
}
