#define _GNU_SOURCE
#include "control_nonce_request.h"
#include "public_nonce_key.h"
#include <assert.h>
#include <errno.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>
static unsigned mode,calls;static struct imortal_control_nonce_attempt state;
static struct imortal_control_admission a;static struct imortal_control_approval_profile p;
ssize_t __real_getrandom(void *,size_t,unsigned);
ssize_t __wrap_getrandom(void *b,size_t n,unsigned flags){
 calls++;assert(n==32&&flags==GRND_NONBLOCK);
 if(mode==1||mode==2){errno=mode==1?EAGAIN:EINTR;return -1;}
 if(mode==3){memset(b,1,16);return 16;}
 if(mode==4){memset(b,0,n);return (ssize_t)n;}
 if(mode==15){unsigned char denied[132],zero[132]={0};assert(!imortal_control_nonce_request(&state,&a,&p,1,denied)&&!memcmp(denied,zero,132));}
 return __real_getrandom(b,n,flags);
}
static unsigned char result[132];static int ok;
static void *foreign(void *v){(void)v;ok=imortal_control_nonce_request(&state,&a,&p,1,result);return NULL;}
int main(int argc,char **argv){
 assert(argc==2);mode=(unsigned)atoi(argv[1]);memset(&a,1,sizeof(a));memcpy(p.public_key_der,public_nonce_key,91);assert(SHA256(public_nonce_key,91,p.authority_sha256));
 memset(p.channel_key_sha256,2,32);memset(p.channel_binding_sha256,3,32);p.epoch=1;p.actor_pid=(uint32_t)getpid();p.actor_uid=geteuid();p.creator_pid=(uint32_t)getppid();p.creator_uid=geteuid();
 a.root.role=3;a.root.uid=geteuid();a.root.gid=getegid();a.actor_pid=p.actor_pid;a.creator_pid=p.creator_pid;a.creator_uid=p.creator_uid;a.epoch=1;a.process_start_ticks=1;a.startup_ms=250;a.total_ms=1000;memcpy(a.channel_binding,p.channel_binding_sha256,32);
 unsigned op=mode==5?0:mode==6?4:mode==16?3:1;
 if(mode==7){a.actor_pid++;p.actor_pid++;}
 if(mode==8)a.root.namespace_inode[0]=0;
 if(mode==9)memset(p.public_key_der,0,91);
 if(mode==10)state.used=9;
 if(mode==14){union{struct imortal_control_nonce_attempt s;unsigned char bytes[132];}alias={0};alias.s.used=1;unsigned char before[132];memcpy(before,alias.bytes,132);assert(!imortal_control_nonce_request(&alias.s,&a,&p,1,alias.bytes)&&!memcmp(before,alias.bytes,132));puts("PASS");return 0;}
 if(mode==11){pthread_t t;assert(!pthread_create(&t,NULL,foreign,NULL));assert(!pthread_join(t,NULL));}
 else ok=imortal_control_nonce_request(&state,mode==12?NULL:&a,&p,op,result);
 assert(ok==(mode==0||mode==13||mode==15||mode==16));assert(calls<=1);
 unsigned char zero[132]={0};if(ok){assert(!memcmp(result,"IMHCQ001",8));unsigned v=0;for(unsigned i=100;i<132;i++)v|=result[i];assert(v);}
 else assert(!memcmp(result,zero,132));
 unsigned char again[132];assert(!imortal_control_nonce_request(&state,&a,&p,op,again)&&!memcmp(again,zero,132));
 if(mode==13){pid_t child=fork();assert(child>=0);if(!child){assert(!imortal_control_nonce_request(&state,&a,&p,op,again));_exit(0);}int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
 puts("PASS");return 0;
}
