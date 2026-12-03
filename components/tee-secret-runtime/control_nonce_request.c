#define _GNU_SOURCE
#include "control_nonce_request.h"
#include <openssl/crypto.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>
static int overlap(const void *a,size_t an,const void *b,size_t bn){
 if(!a||!b)return 0;
 uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
 return x>UINTPTR_MAX-an||y>UINTPTR_MAX-bn||(x<y+bn&&y<x+an);
}
int imortal_control_nonce_request(struct imortal_control_nonce_attempt *s,const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,unsigned op,unsigned char out[132]){
 if(!out){if(s)s->used=1;return 0;}
 if(overlap(s,sizeof(*s),out,132)||overlap(a,sizeof(*a),out,132)||overlap(p,sizeof(*p),out,132)||
  overlap(s,sizeof(*s),a,sizeof(*a))||overlap(s,sizeof(*s),p,sizeof(*p))||overlap(a,sizeof(*a),p,sizeof(*p)))return 0;
 memset(out,0,132);
 if(!s||s->used||s->owner||s->thread)return 0;
 s->used=1;s->owner=getpid();s->thread=(pid_t)syscall(SYS_gettid);
 if(s->owner!=s->thread||!geteuid()||getuid()!=geteuid()||getgid()!=getegid()||!a||!p||op<1||op>3||
  a->actor_pid!=(uint32_t)s->owner||a->root.uid!=geteuid()||a->root.gid!=getegid())return 0;
 unsigned char canonical[448],nonce[32]={0};
 if(!imortal_control_admission_encode(a,p,canonical))return 0;
 ssize_t n=getrandom(nonce,sizeof(nonce),GRND_NONBLOCK);unsigned nonzero=0;
 for(unsigned i=0;i<sizeof(nonce);i++)nonzero|=nonce[i];
 int ok=n==(ssize_t)sizeof(nonce)&&nonzero&&imortal_control_admission_request(a,p,op,nonce,out);
 OPENSSL_cleanse(nonce,sizeof(nonce));if(!ok)memset(out,0,132);return ok;
}
