#define _GNU_SOURCE
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include "execution_registry_exec.h"
#include <assert.h>
#include <elf.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
static atomic_int thread_ready,thread_stop;
static void *other_thread(void *unused){(void)unused;atomic_store(&thread_ready,1);while(!atomic_load(&thread_stop))sched_yield();return NULL;}
static void hash_file(int fd,unsigned char hash[32]){
 EVP_MD_CTX *ctx=EVP_MD_CTX_new();assert(ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1);unsigned char block[16384];off_t at=0;ssize_t got;unsigned size=0;
 while((got=pread(fd,block,sizeof(block),at))>0){assert(EVP_DigestUpdate(ctx,block,(size_t)got)==1);at+=got;}
 assert(got==0&&EVP_DigestFinal_ex(ctx,hash,&size)==1&&size==32);EVP_MD_CTX_free(ctx);
}
int main(int argc,char **argv){
 assert(argc==3);int mode=atoi(argv[2]);int source=open(argv[1],O_RDONLY|O_CLOEXEC);assert(source>=3);int image=memfd_create("public-registry-elf",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(image>=3);unsigned char block[16384];ssize_t got;
 while((got=read(source,block,sizeof(block)))>0){assert(write(image,block,(size_t)got)==got);}
 assert(got==0);close(source);
 if(mode==25){char zero=0;assert(pwrite(image,&zero,1,0)==1);}
 if(mode>=32&&mode<=34){Elf64_Ehdr head;assert(pread(image,&head,sizeof(head),0)==(ssize_t)sizeof(head));
 if(mode==32)head.e_machine=EM_NONE;
 if(mode==33)head.e_type=ET_REL;
 if(mode==34)head.e_ident[EI_CLASS]=ELFCLASS32;
 assert(pwrite(image,&head,sizeof(head),0)==(ssize_t)sizeof(head));}
 int executable=fcntl(image,F_DUPFD_CLOEXEC,20);assert(executable>=20);close(image);
 int policy=memfd_create("public-registry-bootstrap",MFD_ALLOW_SEALING|MFD_CLOEXEC);assert(policy>=3);const char text[]="PUBLIC_REGISTRY_BOOTSTRAP_V1";assert(write(policy,text,sizeof(text)-1)==(ssize_t)(sizeof(text)-1));
 if(mode==57){unsigned char header[32]={0};memcpy(header,"IMRTDEV1",8);header[15]=1;header[23]=2;header[31]=3;assert(!ftruncate(policy,0));assert(lseek(policy,0,SEEK_SET)==0);assert(write(policy,header,32)==32);assert(write(policy,text,sizeof(text)-1)==(ssize_t)(sizeof(text)-1));}
 if(mode==26)assert(!ftruncate(policy,65537));
 if(mode==27)assert(!ftruncate(policy,0));
 int stored=fcntl(policy,F_DUPFD_CLOEXEC,21);assert(stored>=21);close(policy);
 int pair[2],kind=mode==13?SOCK_STREAM:mode==14?SOCK_DGRAM:SOCK_SEQPACKET;assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC,0,pair));assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&(int){1},sizeof(int)));int ipc=fcntl(pair[0],F_DUPFD_CLOEXEC,22);assert(ipc>=22);close(pair[0]);close(pair[1]);
 assert(dup2(ipc,3)==3);close(ipc);assert(dup2(stored,4)==4);close(stored);
 unsigned char exe_hash[32],policy_hash[32];hash_file(executable,exe_hash);hash_file(4,policy_hash);
 if(mode==1)exe_hash[0]^=1;
 if(mode==2)memset(exe_hash,0,32);
 if(mode==3)policy_hash[0]^=1;
 if(mode==4)memset(policy_hash,0,32);
 int seals=F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW;
 if(mode!=5){int selected=mode==6?(seals&~F_SEAL_WRITE)|F_SEAL_FUTURE_WRITE:mode==36?seals&~F_SEAL_SEAL:seals;assert(!fcntl(executable,F_ADD_SEALS,selected));}
 if(mode!=7){int selected=mode==8?(seals&~F_SEAL_WRITE)|F_SEAL_FUTURE_WRITE:mode==37?seals&~F_SEAL_SEAL:seals;assert(!fcntl(4,F_ADD_SEALS,selected));}
 if(mode==9)assert(!fcntl(executable,F_SETFD,0));
 if(mode==10)assert(!fcntl(4,F_SETFD,FD_CLOEXEC));
 if(mode==11)assert(!fcntl(3,F_SETFD,FD_CLOEXEC));
 if(mode==12)assert(!setsockopt(3,SOL_SOCKET,SO_PASSCRED,&(int){0},sizeof(int)));
 if(mode==38){int null=open("/dev/null",O_RDONLY|O_CLOEXEC);assert(null>=5);assert(dup2(null,3)==3);close(null);}
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=5);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
 if(mode==28){int ends[2];assert(!pipe2(ends,O_CLOEXEC));assert(dup2(ends[0],0)==0);close(ends[0]);close(ends[1]);}if(mode==29)close(2);
 int extra[3]={99,99,99};size_t count=0;
 if((mode>=15&&mode<=17)||mode==21){int fd=open("/dev/null",O_RDONLY|(mode==15||mode==21?O_CLOEXEC:0));assert(fd==5);extra[0]=fd;
 if(mode!=15)count=1;
 if(mode==17){extra[1]=fd;count=2;}}
 if(mode>=43&&mode<=55){
  int selected=-1;
  if(mode==43)selected=open("write-sentinel",O_RDWR);
  if(mode==44){int ends[2];assert(!pipe2(ends,0));assert(ends[0]==5&&ends[1]==6);assert(dup2(ends[1],5)==5);close(ends[1]);selected=5;}
  if(mode==45||mode==48||mode==49||mode>=50)selected=open("/dev/null",O_RDWR);
  if(mode==46)selected=open(".",O_RDONLY|O_DIRECTORY);
  if(mode==47){int ends[2];assert(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,ends));selected=ends[0];close(ends[1]);}
  assert(selected==5);extra[0]=selected;count=1;
  if(mode==48){assert(dup2(selected,6)==6);close(selected);extra[0]=6;}
  if(mode==49){int second=open("/dev/null",O_RDWR);assert(second==6);extra[1]=second;count=2;}
 }
 if(mode==18){extra[0]=executable;count=1;}if(mode==19)count=3;
 if(mode==20)count=1;
 if(mode==24)count=1;
 if(mode==41){extra[0]=4;count=1;}
 if(mode==30)assert(lseek(4,5,SEEK_SET)==5);
 if(mode==31){assert(pwrite(4,"X",1,0)==-1);assert(ftruncate(executable,1)==-1);}
 if(mode==39){assert(dup2(executable,4)==4);memcpy(policy_hash,exe_hash,32);}
 pthread_t thread;
 if(mode==35){assert(!pthread_create(&thread,NULL,other_thread,NULL));while(!atomic_load(&thread_ready))sched_yield();}
 if(mode==42){
  struct sock_filter code[]={BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_landlock_create_ruleset,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
  struct sock_fprog filter={.len=4,.filter=code};
  assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&filter));
 }
 struct imortal_registry_tpm_identity expected_device={1,2,3};
 const struct imortal_registry_tpm_identity *expected_pointer=count?&expected_device:NULL;
 if(mode==50){close(5);count=0;expected_pointer=&expected_device;}
 if(mode==51)expected_pointer=NULL;
 if(mode==52)expected_device.object_device=0;
 if(mode==53)expected_device.inode=0;
 if(mode==54)expected_device.device_number=0;
 int result;
 if(mode==55||mode==56)result=imortal_execution_registry_exec(executable,exe_hash,policy_hash,extra,count);
 else result=imortal_execution_registry_exec_v2(mode==40?4:executable,mode==22?NULL:exe_hash,mode==23?NULL:policy_hash,mode==24?NULL:extra,count,expected_pointer);
 if(mode==35){atomic_store(&thread_stop,1);assert(!pthread_join(thread,NULL));}
 return result==0?77:99;
}
