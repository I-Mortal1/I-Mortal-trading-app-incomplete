#define _GNU_SOURCE
#include "staged_replay_client_v1.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *mode;
static atomic_uint ready,stop;
static void *idle(void *p){(void)p;atomic_store(&ready,1);while(!atomic_load(&stop))usleep(1000);return NULL;}
ssize_t __real_getrandom(void *,size_t,unsigned);
ssize_t __wrap_getrandom(void *p,size_t n,unsigned flags){if(!strcmp(mode,"rng-fail"))return -1;
 if(!strcmp(mode,"rng-short"))return 31;
 if(!strcmp(mode,"rng-zero")){memset(p,0,n);return (ssize_t)n;}return __real_getrandom(p,n,flags);}
unsigned char *__real_SHA256(const unsigned char *,size_t,unsigned char *);
unsigned char *__wrap_SHA256(const unsigned char *p,size_t n,unsigned char *out){return !strcmp(mode,"hash-fail")?NULL:__real_SHA256(p,n,out);}
static unsigned descriptors(void){unsigned n=0;for(int i=0;i<1024;i++)if(fcntl(i,F_GETFD)>=0)n++;return n;}
int main(int argc,char **argv){assert(argc==4);mode=argv[1];unsigned creator=(unsigned)strtoul(argv[2],NULL,10),writer=(unsigned)strtoul(argv[3],NULL,10);struct stat st;assert(!fstat(12,&st));assert(!fcntl(12,F_SETFD,FD_CLOEXEC));
 if(strcmp(mode,"no-nnp")){assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));}struct imortal_staged_replay_client_pin_v1 p={.device=st.st_dev,.inode=st.st_ino,.creator_pid=creator,.creator_uid=getuid(),.creator_gid=getgid(),.writer_pid=writer,.writer_uid=getuid(),.writer_gid=getgid(),.timeout_ms=300,.scope={1}};uint8_t key[32]={2},digest[32]={3};
 if(!strcmp(mode,"bad-writer"))p.writer_pid++;
 if(!strcmp(mode,"bad-creator"))p.creator_pid++;
 if(!strcmp(mode,"bad-inode"))p.inode++;
 if(!strcmp(mode,"bad-timeout"))p.timeout_ms=249;
 if(!strcmp(mode,"zero-scope"))memset(p.scope,0,32);
 if(!strcmp(mode,"zero-key"))memset(key,0,32);
 if(!strcmp(mode,"zero-digest"))memset(digest,0,32);
 if(!strcmp(mode,"no-cloexec"))assert(!fcntl(12,F_SETFD,0));
 if(!strcmp(mode,"blocking")){int flags=fcntl(12,F_GETFL);assert(flags>=0&&!fcntl(12,F_SETFL,flags&~O_NONBLOCK));}
 int alias=-1;pthread_t helper;int threaded=!strcmp(mode,"second-thread");if(!strcmp(mode,"socket-alias")){alias=dup(12);assert(alias>=0);}if(threaded){assert(!pthread_create(&helper,NULL,idle,NULL));while(!atomic_load(&ready))usleep(1000);}
 unsigned before=descriptors();struct imortal_staged_replay_client_attempt_v1 state={0};int result=imortal_staged_replay_client_v1_burn(&state,&p,key,digest,1004);assert(result==!strcmp(mode,"success"));assert(atomic_load(&state.used)==1);assert(!imortal_staged_replay_client_v1_burn(&state,&p,key,digest,1004));assert(descriptors()==before);assert(fcntl(12,F_GETFD)>=0);if(alias>=0){assert(fcntl(alias,F_GETFD)>=0);assert(!close(alias));}if(threaded){atomic_store(&stop,1);assert(!pthread_join(helper,NULL));}puts("{\"passed\":true,\"retry_denied\":true,\"descriptor_inventory_preserved\":true}");return 0;}


