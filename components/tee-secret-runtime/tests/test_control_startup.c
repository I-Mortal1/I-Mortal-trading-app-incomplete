#define _GNU_SOURCE
#include "control_startup.h"
#include "runtime_guard.h"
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
static unsigned scenario;
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t which,struct timespec *out){
 int result=__real_clock_gettime(which,out);
 if(!result&&scenario==5&&which==CLOCK_MONOTONIC&&imortal_runtime_guard_owner()==0){out->tv_nsec+=800000000;if(out->tv_nsec>=1000000000){out->tv_sec++;out->tv_nsec-=1000000000;}}
 return result;
}
struct fixture {unsigned configuration_calls,publisher_calls,adoptions;struct imortal_control_startup *state;struct imortal_control_startup_ports *original;uint8_t *hash,*policy;};
static void put(uint8_t *p,uint64_t n,unsigned size){for(unsigned i=0;i<size;i++)p[size-1-i]=(uint8_t)(n>>(i*8));}
static int configuration(struct imortal_control_bootstrap c,const uint8_t digest[32],void *context){
 (void)c;(void)digest;struct fixture *f=context;f->configuration_calls++;
 if(scenario==1)return 0;
 if((scenario==3||scenario==4||scenario==5)&&f->configuration_calls==1)usleep(300000);
 if(scenario==8){f->original->publisher_current=NULL;f->original->principal_current=NULL;f->original->lease.adopt=NULL;f->hash[0]^=1;f->policy[0]^=1;}
 return 1;
}
static int publisher(struct imortal_receiver_result_channel channel,struct imortal_receiver_result_claim claim,void *context){
 (void)channel;(void)claim;struct fixture *f=context;f->publisher_calls++;
 if(scenario==2)return 0;
 if(scenario==3&&f->publisher_calls==1)usleep(750000);
 if(scenario==13)assert(imortal_control_startup_step(f->state)==-1);
 return 1;
}
static int clock_port(uint64_t *out,void *context){(void)context;*out=1001;return 1;}
static int key_current(struct imortal_registry_profile p,void *context){(void)p;(void)context;return 1;}
static int mapping(struct imortal_receiver_result_claim c,const uint8_t digest[32],void *context){(void)c;(void)digest;(void)context;return 1;}
static int message_current(struct imortal_provider_authority a,struct imortal_receiver_message m,void *context){(void)a;(void)m;(void)context;return 1;}
static int identity(struct imortal_receiver_result_claim c,void *context){(void)c;(void)context;return 1;}
static int never_adopt(struct imortal_receiver_result_claim c,struct imortal_registry_challenge q,uint64_t expiry,void *context){(void)c;(void)q;(void)expiry;((struct fixture *)context)->adoptions++;return 0;}
int main(int argc,char **argv){
 assert(argc==3);scenario=(unsigned)atoi(argv[2]);uint8_t wire[2416];FILE *file=fopen(argv[1],"rb");assert(file&&fread(wire,1,sizeof(wire),file)==sizeof(wire));assert(!fclose(file));
 int peers[5];
 for(int fd=3;fd<=7;fd++){
  int pair[2];assert(!socketpair(AF_UNIX,fd==5?SOCK_STREAM:SOCK_SEQPACKET,0,pair)&&pair[0]==fd);
  int yes=1;if(fd!=5)assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)));
  peers[fd-3]=fcntl(pair[1],F_DUPFD_CLOEXEC,16);assert(peers[fd-3]>=16);close(pair[1]);struct stat st;assert(!fstat(fd,&st));uint8_t *p=wire+400+(fd-3)*96;
  put(p+8,(uint64_t)getpid(),4);put(p+12,(uint64_t)getpid(),4);put(p+16,getuid(),4);put(p+20,getuid(),4);put(p+24,getgid(),4);put(p+28,getgid(),4);put(p+32,st.st_dev,8);put(p+40,st.st_ino,8);
 }
 int input=memfd_create("public-startup-config",MFD_ALLOW_SEALING);assert(input==8&&write(input,wire,sizeof(wire))==(ssize_t)sizeof(wire));assert(dup2(input,9)==9);close(input);assert(!fcntl(9,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE));
 uint8_t hash[32],policy[32];assert(SHA256(wire,sizeof(wire),hash));memcpy(policy,wire+16,32);if(scenario==7)hash[0]^=1;
 struct imortal_control_bootstrap c;assert(imortal_control_bootstrap_decode(wire,sizeof(wire),&c));
 struct imortal_receiver_principal public_ids={0};strcpy(public_ids.account,"account");strcpy(public_ids.agent,"agent");strcpy(public_ids.device,"device");strcpy(public_ids.session,"session");
 uint8_t projection[1296]={0},packet[1336];assert(imortal_receiver_control_encode(3,1,1015000,&c.claim,&public_ids,projection));assert(imortal_receiver_projection_packet(&c.claim,projection,sizeof(projection),packet));
 if(scenario==6)packet[0]^=1;
 if(scenario==12){pid_t wrong=fork();assert(wrong>=0);if(!wrong){assert(send(peers[4],packet,sizeof(packet),MSG_NOSIGNAL)==sizeof(packet));_exit(0);}assert(waitpid(wrong,NULL,0)==wrong);}
 else if(scenario!=11)assert(send(peers[4],packet,sizeof(packet),MSG_NOSIGNAL)==sizeof(packet));
 pid_t child=fork();assert(child>=0);
 if(child){for(int fd=3;fd<=9;fd++)close(fd);int status=0;pid_t got;do{got=waitpid(child,&status,0);}while(got<0&&errno==EINTR);assert(got==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);for(unsigned i=0;i<5;i++)close(peers[i]);return 0;}
 for(unsigned i=0;i<5;i++)close(peers[i]);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);assert(null>=8);for(int fd=0;fd<3;fd++)assert(dup2(null,fd)==fd);close(null);
 struct imortal_control_startup state={0};struct fixture fixture={.state=&state,.hash=hash,.policy=policy};
 struct imortal_control_startup_ports ports={.configuration_current=configuration,.configuration_context=&fixture,.lease={clock_port,message_current,key_current,identity,never_adopt,never_adopt,&fixture},.principal_clock=clock_port,.principal_admission=key_current,.principal_current=mapping,.principal_context=&fixture,.publisher_current=publisher,.publisher_context=&fixture};fixture.original=&ports;
 if(scenario==9)ports.lease.adopt=NULL;
 if(scenario==10)policy[0]^=1;
 int staged=imortal_control_startup_begin(&state,hash,policy,&ports);
 if(scenario==1||scenario==2||scenario==3||scenario==7||scenario==9||scenario==10){assert(!staged);assert(imortal_control_startup_step(&state)==-1);_exit(0);}
 assert(staged&&fcntl(9,F_GETFD)==-1);
 if(scenario==4)usleep(750000);
 int status=0;for(unsigned i=0;i<1100&&!status;i++){status=imortal_control_startup_step(&state);if(!status)usleep(1000);}
 int success=scenario==0||scenario==8||scenario==13;
 assert(status==(success?1:-1)&&fixture.adoptions==0);assert(imortal_control_startup_step(&state)==-1);
 if(success)assert(imortal_receiver_principal_control_close());
 if(scenario==5)assert(imortal_runtime_guard_owner()==0&&!imortal_receiver_principal_control_close());
 _exit(0);
}
