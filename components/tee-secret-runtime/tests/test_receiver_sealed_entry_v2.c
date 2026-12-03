#define _GNU_SOURCE
/* I_Mortal descriptor mapping fixtures; sealed loader calls wrapped, no exec. */
#include "receiver_sealed_entry_v2.h"
#include "runtime_guard.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
static const int slots[15]={20,21,22,23,30,31,32,33,40,41,42,43,44,45,46};
static unsigned mode,role,dups;static int armed;
static struct imortal_receiver_sealed_plan_v2 plans[3];static struct stat ids[15];
static _Atomic unsigned *called;
int __real_dup3(int,int,int);
int __wrap_dup3(int a,int b,int flags){if(armed&&mode==21&&++dups==2){errno=EMFILE;return -1;}return __real_dup3(a,b,flags);}
static int loaded(unsigned selected,const struct imortal_receiver_root_policy *p,const uint8_t *exe,const uint8_t *cfg){
 assert(selected==role&&p!=&plans[role].root&&p->role==role+1);
 assert(p->root_inode==100+role&&exe[0]==role*2+1&&cfg[0]==role*2+2);
 unsigned start=role==0?0:role==1?4:8,count=role==2?7:4;
 const int final[]={3,4,5,6,7,8,9,10};assert(!imortal_runtime_guard_null_standard_streams());assert(!imortal_runtime_guard_inherited_descriptors(final,role==2?8:4));
 for(unsigned i=0;i<count;i++){struct stat st;int fd=(int)i+3;assert(!fstat(fd,&st)&&st.st_dev==ids[start+i].st_dev&&st.st_ino==ids[start+i].st_ino);assert(fcntl(fd,F_GETFD)==(((role<2&&i==0)||(role==2&&i==5))?FD_CLOEXEC:0));}
 for(unsigned i=0;i<15;i++)assert(fcntl(slots[i],F_GETFD)<0&&errno==EBADF);
 if(mode==22)assert(!imortal_receiver_sealed_node_v2(plans));
 if(mode==23){char text[6];assert(recv(3,text,6,MSG_PEEK|MSG_DONTWAIT)==6&&!memcmp(text,"PUBLIC",6));}
 atomic_fetch_add(called,1);return 1; /* Every loader return must deny/clean up. */
}
int __wrap_imortal_receiver_isolated_node_exec(const struct imortal_receiver_root_policy *p,const uint8_t *e,const uint8_t *c){return loaded(0,p,e,c);}
int __wrap_imortal_principal_exec(const struct imortal_receiver_root_policy *p,const uint8_t *e,const uint8_t *c){return loaded(1,p,e,c);}
int __wrap_imortal_control_exec_v2(const struct imortal_receiver_root_policy *p,const uint8_t *e,const uint8_t *c){return loaded(2,p,e,c);}
static void sealed(int target,off_t size,int seal){int fd=memfd_create("public-fixture",MFD_CLOEXEC|MFD_ALLOW_SEALING);assert(fd>=3&&fd!=target);assert(!ftruncate(fd,size));if(seal)assert(!fcntl(fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL));assert(dup3(fd,target,O_CLOEXEC)==target);close(fd);}
static int channel(int target,int kind,int pass){int pair[2];assert(!socketpair(AF_UNIX,kind|SOCK_CLOEXEC,0,pair));assert(dup3(pair[0],target,O_CLOEXEC)==target);close(pair[0]);if(pass){int one=1;assert(!setsockopt(target,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));}int peer=fcntl(pair[1],F_DUPFD_CLOEXEC,100);assert(peer>=100);close(pair[1]);return peer;}
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);assert(mode<27);role=mode<3?mode:(mode==12||mode==13||mode==17||mode==18||mode==23||mode==26)?2:mode==11?1:0;
 int peers[15],authority_peer=-1;for(unsigned i=0;i<15;i++){peers[i]=-1;int file=i==0||i==1||i==4||i==5||i==13||i==14;
  if(file)sealed(slots[i],i==14?(mode==13?64:2528):64,!(mode==7&&i==0));
  else {int strict=i==6||i==7||i==8||i==9||i==12;int kind=strict?SOCK_SEQPACKET:SOCK_STREAM;if(mode==10&&i==2)kind=SOCK_SEQPACKET;if(mode==12&&i==8)kind=SOCK_STREAM;peers[i]=channel(slots[i],kind,!(mode==11&&i==6));}
  assert(!fstat(slots[i],ids+i));
 }
 if(role==2||mode==16){authority_peer=channel(10,SOCK_SEQPACKET,1);assert(!fcntl(10,F_SETFD,0));assert(!fcntl(10,F_SETFL,fcntl(10,F_GETFL)|O_NONBLOCK));struct timeval t={1,0};assert(!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));assert(!setsockopt(10,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t)));}
 for(unsigned i=0;i<3;i++){plans[i].root=(struct imortal_receiver_root_policy){.root_device=1,.root_inode=100+i,.uid=getuid(),.gid=getgid(),.role=i+1};for(unsigned j=0;j<6;j++)plans[i].root.namespace_inode[j]=200+j;memset(plans[i].executable_sha256,(int)(i*2+1),32);memset(plans[i].bootstrap_sha256,(int)(i*2+2),32);}
 if(mode==3)memset(plans[0].executable_sha256,0,32);
 if(mode==4)plans[0].root.role=3;
 if(mode==5)close(21);
 if(mode==6)assert(!fcntl(20,F_SETFD,0));
 if(mode==8)assert(dup3(22,23,O_CLOEXEC)==23);
 if(mode==9)assert(dup3(22,60,O_CLOEXEC)==60);
 if(mode==17)close(10);
 if(mode==18)assert(!fcntl(10,F_SETFD,FD_CLOEXEC));
 if(mode==19)plans[1].root.namespace_inode[0]=0;
 if(mode==23)assert(send(peers[8],"PUBLIC",6,0)==6);
 if(mode==24)plans[0].root.uid++;
 if(mode==25)memcpy(plans[2].bootstrap_sha256,plans[0].executable_sha256,32);
 if(mode==26){struct timeval t={0,250000};assert(!setsockopt(10,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t)));}
 called=mmap(NULL,2*sizeof(*called),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);assert(called!=MAP_FAILED);atomic_init(called,0);atomic_init(called+1,0);
 pid_t child=fork();assert(child>=0);
 if(!child){
  for(unsigned i=0;i<15;i++){if(peers[i]>=0)close(peers[i]);}
  if(authority_peer>=0)close(authority_peer);
  int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=3&&null<10);for(int fd=0;fd<3;fd++)if(mode!=14||fd!=1)assert(dup2(null,fd)==fd);close(null);
  if(mode!=15)assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
  int (*const entries[3])(void *)={imortal_receiver_sealed_node_v2,imortal_receiver_sealed_principal_v2,imortal_receiver_sealed_control_v2};armed=1;
  atomic_store(called+1,1);assert(entries[role](mode==20?NULL:plans)==0);atomic_store(called+1,2);assert(entries[role](plans)==0);
  unsigned positive=mode<=2||mode==22||mode==23;assert(atomic_load(called)==positive);
  if(positive||mode==21){for(unsigned i=0;i<15;i++)assert(fcntl(slots[i],F_GETFD)<0);for(unsigned i=0;i<(role==2?7u:4u);i++)assert(fcntl((int)i+3,F_GETFD)<0);}
  _exit(0);
 }
 int status;assert(waitpid(child,&status,0)==child);if(!WIFEXITED(status)||WEXITSTATUS(status)!=0){fprintf(stderr,"PUBLIC_FIXTURE_STAGE=%u CALLS=%u STATUS=%d\n",atomic_load(called+1),atomic_load(called),status);}assert(WIFEXITED(status)&&WEXITSTATUS(status)==0);
 for(unsigned i=0;i<15;i++){if(fcntl(slots[i],F_GETFD)>=0)close(slots[i]);if(peers[i]>=0)close(peers[i]);}
 if(fcntl(10,F_GETFD)>=0){close(10);}
 if(authority_peer>=0){close(authority_peer);}
 if(fcntl(60,F_GETFD)>=0){close(60);}
 assert(!munmap(called,2*sizeof(*called)));return 0;
}



