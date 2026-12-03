#define _GNU_SOURCE
#include "control_host.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static void hashfd(int fd,uint8_t digest[32]){
 EVP_MD_CTX *ctx=EVP_MD_CTX_new();assert(ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1);unsigned char bytes[16384];unsigned length=0;ssize_t n;off_t offset=0;
 while((n=pread(fd,bytes,sizeof(bytes),offset))>0){assert(EVP_DigestUpdate(ctx,bytes,(size_t)n)==1);offset+=n;}
 assert(!n&&EVP_DigestFinal_ex(ctx,digest,&length)==1&&length==32);EVP_MD_CTX_free(ctx);
}
int main(int argc,char **argv){
 assert(argc==3);int mode=atoi(argv[1]);struct imortal_receiver_root_policy policy={.uid=getuid(),.gid=getgid(),.role=IMORTAL_ROOT_NATIVE_CONTROL};struct stat st;assert(!lstat("/",&st));policy.root_device=st.st_dev;policy.root_inode=st.st_ino;
 const char *names[]={"/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/pid","/proc/self/ns/user","/proc/self/ns/ipc","/proc/self/ns/uts"};
 for(unsigned i=0;i<6;i++){int fd=open(names[i],O_RDONLY|O_CLOEXEC);assert(fd>=3&&!fstat(fd,&st));policy.namespace_inode[i]=st.st_ino;close(fd);}
 int source=open("/dev/control-target",O_RDONLY|O_CLOEXEC),image=memfd_create("public-control-elf",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(source==3&&image==4);
 unsigned char buf[16384];ssize_t n;while((n=read(source,buf,sizeof(buf)))>0)assert(write(image,buf,(size_t)n)==n);assert(!n);assert(dup3(image,8,O_CLOEXEC)==8);close(image);close(source);
 uint8_t wire[2416];FILE *file=fopen(argv[2],"rb");assert(file&&fread(wire,1,sizeof(wire),file)==sizeof(wire));assert(!fclose(file));
 int peers[5];
 for(int fd=3;fd<=7;fd++){
  int pair[2],type=(fd==5||fd==6)&&mode!=32?SOCK_STREAM:SOCK_SEQPACKET;assert(!socketpair(AF_UNIX,type,0,pair)&&pair[0]==fd);
  int yes=1;if(type==SOCK_SEQPACKET)assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
  peers[fd-3]=fcntl(pair[1],F_DUPFD_CLOEXEC,16);assert(peers[fd-3]>=16);close(pair[1]);
  struct stat st;assert(!fstat(fd,&st));uint8_t *p=wire+400+(fd-3)*96;
  #define PUT(at,value,size) do{uint64_t v=(uint64_t)(value);for(unsigned n=0;n<(size);n++)p[(at)+(size)-1-n]=(uint8_t)(v>>(n*8));}while(0)
  PUT(4,type==SOCK_SEQPACKET?2:1,4);PUT(8,getpid(),4);PUT(12,getpid(),4);PUT(16,getuid(),4);PUT(20,getuid(),4);PUT(24,getgid(),4);PUT(28,getgid(),4);PUT(32,st.st_dev,8);PUT(40,st.st_ino,8);
  #undef PUT
 }
 if(mode==37)wire[419]^=1;
 if(mode==38)wire[12]=1;
 if(mode==39){wire[8]=wire[9]=wire[10]=0;wire[11]=250;}
 int config=memfd_create("public-control-config",MFD_ALLOW_SEALING);assert(config==10||config==9);assert(write(config,wire,sizeof(wire))==(ssize_t)sizeof(wire));if(config!=9){assert(dup2(config,9)==9);close(config);}
 uint8_t executable[32],bootstrap[32];hashfd(8,executable);hashfd(9,bootstrap);
 int seals=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
 if(mode!=3)assert(!fcntl(8,F_ADD_SEALS,seals));
 if(mode!=4)assert(!fcntl(9,F_ADD_SEALS,seals));
 uint8_t authority[73];memcpy(authority,"IMCA0001",8);memcpy(authority+8,bootstrap,32);memcpy(authority+40,wire+16,32);authority[72]=mode>=40?(uint8_t)(mode-36):mode==33?0:mode==34?2:mode==39?3:1;
 if(mode==35)authority[8]^=1;
 if(mode==36)authority[40]^=1;
 assert(send(peers[3],authority,sizeof(authority),MSG_NOSIGNAL)==(ssize_t)sizeof(authority));
 struct imortal_control_bootstrap decoded;assert(imortal_control_bootstrap_decode(wire,2416,&decoded)||mode==38);
 if(mode!=38){struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");uint8_t projection[1296]={0},packet[1336];assert(imortal_receiver_control_encode(3,1,1015000,&decoded.claim,&ids,projection));assert(imortal_receiver_projection_packet(&decoded.claim,projection,1296,packet));assert(send(peers[4],packet,1336,MSG_NOSIGNAL)==1336);
 uint8_t request[96]={0};memcpy(request,"IMLC0001",8);request[11]=4;request[15]=1;memcpy(request+16,decoded.claim.message.frame_sha256,32);memcpy(request+48,decoded.claim.message.request_id,16);memcpy(request+64,decoded.claim.channel_binding,32);assert(send(peers[1],request,96,MSG_NOSIGNAL)==96);}
 pid_t child=fork();assert(child>=0);
 if(child){for(int fd=3;fd<=9;fd++)close(fd);int status=0;pid_t got;do{got=waitpid(child,&status,0);}while(got<0&&errno==EINTR);assert(got==child&&WIFEXITED(status));int result=WEXITSTATUS(status);uint8_t report[8]={0};ssize_t received=recv(peers[3],report,8,MSG_DONTWAIT);
 if(mode==0||mode==32||mode==47||mode==52){assert(result==0&&received==8&&report[4]==1);uint8_t reply[1112];assert(recv(peers[1],reply,1112,MSG_DONTWAIT)==1112&&!memcmp(reply,"IMLR0001",8)&&reply[11]==4);}
 if(received==8){assert(!memcmp(report,"IMHS",4)&&report[5]==1&&report[7]==0);if(mode==41||mode==42||mode==43||mode==54)assert(report[4]==1);}
 if(mode==40||mode==44||mode==45||mode==46||mode==48||mode==51||mode==53)assert(received==8&&report[4]==0);
 if(mode==49||mode==50)assert(received<=0);
 for(unsigned i=0;i<5;i++)close(peers[i]);
 return result;}
 for(unsigned i=0;i<5;i++)close(peers[i]);
 if(mode==1)executable[0]^=1;
 if(mode==2)bootstrap[0]^=1;
 if(mode==5)assert(!fcntl(8,F_SETFD,0));
 if(mode==6)assert(!fcntl(9,F_SETFD,FD_CLOEXEC));
 if(mode==7)assert(open("/dev/null",O_RDONLY|O_CLOEXEC)>=10);
 if(mode==8)assert(dup2(3,4)==4);
 if(mode==9)close(7);
 if(mode==10){int no=0;assert(!setsockopt(7,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
 if(mode==11)assert(!fcntl(3,F_SETFD,FD_CLOEXEC));
 if(mode==12)memset(executable,0,32);
 if(mode==13)memset(bootstrap,0,32);
 if(mode==14)policy.role=IMORTAL_ROOT_PRINCIPAL;
 if(mode==15)policy.root_inode++;
 if(mode==16)policy.namespace_inode[0]++;
 if(mode==17)policy.uid++;
 if(mode==18)assert(!chdir("/state"));
 if(mode==19)assert(!shutdown(5,SHUT_RDWR));
 if(mode==20){close(6);int unused[2];assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,unused)&&unused[0]==6);close(unused[1]);}
 if(mode==21){assert(dup2(8,9)==9);memcpy(bootstrap,executable,32);}
 if(mode==28)policy.root_device=0;
 if(mode==29||mode==30){int no=0;assert(!setsockopt(mode==29?4:3,SOL_SOCKET,SO_PASSCRED,&no,sizeof(no)));}
 if(mode==31)assert(dup2(5,6)==6);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
 if(mode==22)assert(dup2(3,1)==1);
 return imortal_control_exec(mode==23?NULL:&policy,mode==24?NULL:executable,mode==25?NULL:bootstrap)==0?77:95;
}
