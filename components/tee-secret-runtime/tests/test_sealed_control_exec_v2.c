#define _GNU_SOURCE
/* I_Mortal real sealed mapper to control exec fixture; public lifecycle only. */
#include "receiver_sealed_entry_v2.h"
#include "control_host_v2.h"
#include "control_exec_v2.h"
#include <elf.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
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
static unsigned *loader_reached;
int __real_imortal_control_exec_v2(const struct imortal_receiver_root_policy *,const uint8_t *,const uint8_t *);
int __wrap_imortal_control_exec_v2(const struct imortal_receiver_root_policy *p,const uint8_t *e,const uint8_t *c){*loader_reached=1;int result=__real_imortal_control_exec_v2(p,e,c);*loader_reached=2;return result;}
static void hashfd(int fd,uint8_t out[32]){EVP_MD_CTX *c=EVP_MD_CTX_new();assert(c&&EVP_DigestInit_ex(c,EVP_sha256(),NULL)==1);uint8_t bytes[16384];ssize_t n;off_t offset=0;while((n=pread(fd,bytes,sizeof(bytes),offset))>0){assert(EVP_DigestUpdate(c,bytes,(size_t)n)==1);offset+=n;}unsigned size=0;assert(!n&&EVP_DigestFinal_ex(c,out,&size)==1&&size==32);EVP_MD_CTX_free(c);}
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[size-1-i]=(uint8_t)(n>>(8*i));}
static void dummy_file(int target){int fd=memfd_create("public-unused-role",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(fd>=3&&!ftruncate(fd,64)&&!fcntl(fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));assert(dup3(fd,target,O_CLOEXEC)==target);close(fd);}
static int dummy_channel(int target,int kind){int pair[2];assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC,0,pair));int one=1;if(kind==SOCK_SEQPACKET)assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));assert(dup3(pair[0],target,O_CLOEXEC)==target);close(pair[0]);int peer=fcntl(pair[1],F_DUPFD_CLOEXEC,100);assert(peer>=100);close(pair[1]);return peer;}
int main(int argc,char **argv){
 assert(argc==3);unsigned mode=(unsigned)atoi(argv[1]);assert(mode<61);uint8_t wire[2528];FILE *f=fopen(argv[2],"rb");assert(f&&fread(wire,1,sizeof(wire),f)==sizeof(wire)&&fgetc(f)==EOF&&!fclose(f));
 int source=open("/dev/control-target",O_RDONLY|O_CLOEXEC),image=memfd_create("public-v2-control-elf",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(source==3&&image==4);
 uint8_t bytes[16384];ssize_t n;while((n=read(source,bytes,sizeof(bytes)))>0)assert(write(image,bytes,(size_t)n)==n);assert(!n&&dup3(image,8,O_CLOEXEC)==8);close(source);close(image);
 if(mode==46){uint8_t bad=0;assert(pwrite(8,&bad,1,0)==1);}
 if(mode==47){uint8_t bad[2]={0};assert(pwrite(8,bad,2,18)==2);}
 if(mode==48){uint8_t bad=ELFCLASS32;assert(pwrite(8,&bad,1,EI_CLASS)==1);}
 if(mode!=34)assert(!fcntl(8,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
 int peers[6];
 for(int fd=3;fd<=7;fd++){
  int pair[2],kind=fd==6&&mode==57?SOCK_DGRAM:(fd==5||fd==6)&&mode!=30?SOCK_STREAM:SOCK_SEQPACKET;assert(!socketpair(AF_UNIX,kind,0,pair)&&pair[0]==fd);int yes=1;if(kind==SOCK_SEQPACKET)assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
  peers[fd-3]=fcntl(pair[1],F_DUPFD_CLOEXEC,16);assert(peers[fd-3]>=16);close(pair[1]);struct stat st;assert(!fstat(fd,&st));uint8_t *out=wire+400+(fd-3)*96;
  put(out+4,kind==SOCK_STREAM?1:2,4);put(out+8,(uint64_t)getpid(),4);put(out+12,(uint64_t)getpid(),4);put(out+16,getuid(),4);put(out+20,getuid(),4);put(out+24,getgid(),4);put(out+28,getgid(),4);put(out+32,st.st_dev,8);put(out+40,st.st_ino,8);
 }
 int pair[2];assert(!socketpair(AF_UNIX,(mode==51?SOCK_STREAM:SOCK_SEQPACKET)|SOCK_NONBLOCK,0,pair)&&pair[0]==9&&pair[1]==10);peers[5]=fcntl(pair[1],F_DUPFD_CLOEXEC,16);assert(peers[5]>=16&&dup2(pair[0],10)==10);close(pair[0]);
 int yes=1;struct timeval timeout={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))&&!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));
 struct stat st;assert(!fstat(10,&st));put(wire+2428,(uint64_t)getpid(),4);put(wire+2432,getuid(),4);put(wire+2436,getgid(),4);put(wire+2440,st.st_dev,8);put(wire+2448,st.st_ino,8);if(mode==23)put(wire+2424,500,4);
 if(mode==49)memcpy(wire,"IMCF0001",8);
 int config=memfd_create("public-v2-control-config",MFD_ALLOW_SEALING);assert(config==9&&write(9,wire,sizeof(wire))==(ssize_t)sizeof(wire));if(mode==50)assert(!ftruncate(9,2527));
 if(mode!=22)assert(!fcntl(9,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));
 const unsigned fixture_modes[]={1,0,2,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,1,1,1,1,1,1,1,1,1,1,19,20,1,21};
 uint8_t authority[73];memcpy(authority,"IMCA0001",8);assert(SHA256(wire,sizeof(wire),authority+8));memcpy(authority+40,wire+16,32);authority[72]=(uint8_t)fixture_modes[mode<32?mode:0];if(mode==24)authority[8]^=1;if(mode==25)authority[40]^=1;assert(send(peers[3],authority,sizeof(authority),MSG_NOSIGNAL)==73);
 uint8_t fixture_template[2528];memcpy(fixture_template,wire,sizeof(wire));memcpy(fixture_template,"IMCF0002",8);struct imortal_control_bootstrap_v2 decoded;assert(imortal_control_bootstrap_v2_decode(fixture_template,sizeof(fixture_template),&decoded));struct imortal_receiver_principal ids={0};strcpy(ids.account,"account");strcpy(ids.agent,"agent");strcpy(ids.device,"device");strcpy(ids.session,"session");
 uint8_t projection[1296]={0},claim[352],packet[1336]={0};assert(imortal_receiver_control_encode(3,1,1015000,&decoded.base.claim,&ids,projection)&&imortal_receiver_principal_claim(&decoded.base.claim,claim));memcpy(packet,"IMPB0001",8);assert(SHA256(claim,sizeof(claim),packet+8));memcpy(packet+40,projection,sizeof(projection));assert(send(peers[4],packet,sizeof(packet),MSG_NOSIGNAL)==1336);
 uint8_t request[96]={0};memcpy(request,"IMLC0001",8);put(request+8,4,4);put(request+12,1,4);memcpy(request+16,decoded.base.claim.message.frame_sha256,32);memcpy(request+48,decoded.base.claim.message.request_id,16);memcpy(request+64,decoded.base.claim.channel_binding,32);assert(send(peers[1],request,sizeof(request),MSG_NOSIGNAL)==96);
 for(unsigned i=0;i<6;i++){int high=fcntl(peers[i],F_DUPFD_CLOEXEC,100);assert(high>=100);close(peers[i]);peers[i]=high;}
 dummy_file(20);dummy_file(21);dummy_file(30);dummy_file(31);
 int unused_peers[4]={dummy_channel(22,SOCK_STREAM),dummy_channel(23,SOCK_STREAM),dummy_channel(32,SOCK_SEQPACKET),dummy_channel(33,SOCK_SEQPACKET)};
 loader_reached=mmap(NULL,sizeof(*loader_reached),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(loader_reached!=MAP_FAILED);
 pid_t child=fork();assert(child>=0);
 if(!child){
  for(unsigned i=0;i<6;i++){close(peers[i]);}
  for(unsigned i=0;i<4;i++)close(unused_peers[i]);
  if(mode==20)close(10);
  if(mode==21)assert(open("/dev/null",O_RDONLY)==11);
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
  struct imortal_receiver_root_policy policy={.uid=getuid(),.gid=getgid(),.role=IMORTAL_ROOT_NATIVE_CONTROL};struct stat root;assert(!lstat("/",&root));policy.root_device=root.st_dev;policy.root_inode=root.st_ino;
  const char *names[]={"/proc/self/ns/mnt","/proc/self/ns/net","/proc/self/ns/pid","/proc/self/ns/user","/proc/self/ns/ipc","/proc/self/ns/uts"};for(unsigned i=0;i<6;i++){int fd=open(names[i],O_RDONLY|O_CLOEXEC);assert(fd>=3&&!fstat(fd,&root));policy.namespace_inode[i]=root.st_ino;close(fd);}
  uint8_t executable[32],configuration[32];hashfd(8,executable);hashfd(9,configuration);
  if(mode==18)assert(!setenv("UNTRUSTED","public-canary",1));
  if(mode==19)assert(!setenv("OPENSSL_MODULES","/tmp/untrusted-public-modules",1));
  if(mode==32)executable[0]^=1;
  if(mode==33)configuration[0]^=1;
  if(mode==35)assert(!fcntl(9,F_SETFD,FD_CLOEXEC));
  if(mode==36)assert(!fcntl(8,F_SETFD,0));
  if(mode==37)memset(executable,0,32);
  if(mode==38)memset(configuration,0,32);
  if(mode==39)policy.role=IMORTAL_ROOT_PRINCIPAL;
  if(mode==40)policy.root_inode++;
  if(mode==41)policy.namespace_inode[0]++;
  if(mode==45){assert(dup2(8,9)==9);memcpy(configuration,executable,32);}
  if(mode==52)assert(!fcntl(10,F_SETFL,fcntl(10,F_GETFL)&~O_NONBLOCK));
  if(mode==53||mode==54){struct timeval t=mode==53?(struct timeval){0,0}:(struct timeval){0,500000};assert(!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));if(mode==53)assert(!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));}
  if(mode==55){assert(dup2(3,10)==10);assert(!fcntl(10,F_SETFL,fcntl(10,F_GETFL)|O_NONBLOCK));struct timeval t={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t))&&!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));}
  if(mode==56)assert(!fcntl(10,F_SETFD,FD_CLOEXEC));
  if(mode==58)policy.uid++;
  if(mode==59){int fd=open("/dev/null",O_RDONLY);assert(fd==11&&dup2(fd,12)==12);close(fd);}
  if(mode==60)assert(!imortal_control_exec(&policy,executable,configuration)&&fcntl(8,F_GETFD)>=0&&fcntl(9,F_GETFD)>=0&&fcntl(10,F_GETFD)>=0);
  struct imortal_receiver_sealed_plan_v2 plans[3]={0};
  for(unsigned i=0;i<3;i++){plans[i].root=policy;plans[i].root.role=i+1;memset(plans[i].executable_sha256,(int)(i*2+1),32);memset(plans[i].bootstrap_sha256,(int)(i*2+2),32);}
  plans[2].root=policy;memcpy(plans[2].executable_sha256,executable,32);memcpy(plans[2].bootstrap_sha256,configuration,32);
  for(int fd=3;fd<=9;fd++){assert(dup3(fd,fd+37,O_CLOEXEC)==fd+37);close(fd);}
  assert(!imortal_receiver_sealed_control_v2(plans));_exit(77);
 }
 for(int fd=3;fd<=10;fd++){close(fd);}
 const int unused_slots[]={20,21,22,23,30,31,32,33};for(unsigned i=0;i<8;i++)close(unused_slots[i]);
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status));int code=WEXITSTATUS(status),success=mode==0||mode==10||mode==15||mode==18||mode==19||mode==30||mode==60;if(code!=(success?0:77))fprintf(stderr,"PUBLIC mode=%u exit=%d loader=%u\n",mode,code,*loader_reached);assert(code==(success?0:77));
 uint8_t report[8];ssize_t received=recv(peers[3],report,sizeof(report),MSG_DONTWAIT);int no_retirement=mode==12||mode==13||mode==20||mode==21||mode==22||mode==26||mode==27||(mode>=32&&mode<=59);
 if(no_retirement)assert(received<=0);else{assert(received==8&&!memcmp(report,"IMHS",4)&&report[5]==1&&report[7]==0);if(success||mode==4||mode==5||mode==6||mode==17)assert(report[4]==1);}
 if(success){uint8_t reply[1112];assert(recv(peers[1],reply,sizeof(reply),MSG_DONTWAIT)==1112&&!memcmp(reply,"IMLR0001",8)&&reply[11]==4);}
 for(unsigned i=0;i<6;i++){close(peers[i]);}
 for(unsigned i=0;i<4;i++)close(unused_peers[i]);
 assert(!munmap(loader_reached,sizeof(*loader_reached)));
 return 0;
}
