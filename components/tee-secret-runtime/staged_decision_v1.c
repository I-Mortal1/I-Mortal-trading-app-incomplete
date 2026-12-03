#define _GNU_SOURCE
#include "staged_decision_v1.h"
#include <openssl/sha.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static int budget(struct timespec start,struct timespec *last){struct timespec n;if(clock_gettime(CLOCK_MONOTONIC,&n)||n.tv_sec<last->tv_sec||(n.tv_sec==last->tv_sec&&n.tv_nsec<last->tv_nsec))return 0;time_t sec=n.tv_sec-start.tv_sec;long ns=n.tv_nsec-start.tv_nsec;if(ns<0){sec--;ns+=1000000000;}if(sec<0||sec>=5)return 0;*last=n;return 1;}
static int fresh(imortal_staged_decision_clock_v1 clock,void *ctx,uint64_t *last,const struct imortal_staged_admission_claim_v1 *c,uint64_t expires,struct timespec start,struct timespec *mono){uint64_t n=0;if(clock(&n,ctx)!=1||!n||n<*last||n<c->started_at||n>=c->expires_at||n>=expires||!budget(start,mono))return 0;*last=n;return 1;}
static int current(imortal_staged_decision_current_v1 port,struct imortal_staged_decision_profile_v1 p,const uint8_t digest[32],void *ctx){uint8_t copy[32];memcpy(copy,digest,32);return port(p,copy,ctx)==1&&!memcmp(copy,digest,32);}
int imortal_staged_decision_v1_verify_once(struct imortal_staged_decision_attempt_v1 *state,const struct imortal_staged_decision_profile_v1 *profile,const struct imortal_staged_admission_claim_v1 *claim,const uint8_t *wire,size_t size,imortal_staged_decision_clock_v1 clock,imortal_staged_decision_current_v1 trust,imortal_staged_decision_burn_v1 burn,void *ctx){
 if(!state||atomic_exchange(&state->used,1)!=0)return 0;
 if(geteuid()==0||getuid()!=geteuid()||getgid()!=getegid()||(pid_t)syscall(SYS_gettid)!=getpid()||!profile||!claim||!wire||size!=160||!clock||!trust||!burn)return 0;
 struct timespec start,last;if(clock_gettime(CLOCK_MONOTONIC,&start))return 0;last=start;
 const struct imortal_staged_decision_profile_v1 p=*profile;const struct imortal_staged_admission_claim_v1 c=*claim;uint8_t receipt[160],digest[32];memcpy(receipt,wire,160);unsigned nonzero=0;for(unsigned i=0;i<32;i++)nonzero|=p.authority_namespace[i];if(!nonzero||!imortal_staged_admission_claim_v1_digest(&c,digest))return 0;
 uint64_t now=0,expires=0;for(unsigned i=88;i<96;i++)expires=expires<<8|receipt[i];
 if(!fresh(clock,ctx,&now,&c,expires,start,&last)||!imortal_staged_receipt_v1_verify(&p.receipt,&c,receipt,160,now)||!budget(start,&last)||!current(trust,p,digest,ctx)||!fresh(clock,ctx,&now,&c,expires,start,&last))return 0;
 static const char domain[]="I_MORTAL:STAGED-RECEIVER-NONCE-BURN:V1";uint8_t message[sizeof(domain)+64],key[32],keycopy[32],digestcopy[32];memcpy(message,domain,sizeof(domain));memcpy(message+sizeof(domain),p.authority_namespace,32);memcpy(message+sizeof(domain)+32,c.nonce,32);if(!SHA256(message,sizeof(message),key))return 0;
 memcpy(keycopy,key,32);memcpy(digestcopy,digest,32);
 if(burn(keycopy,digestcopy,expires,ctx)!=1||memcmp(keycopy,key,32)||memcmp(digestcopy,digest,32)||!fresh(clock,ctx,&now,&c,expires,start,&last)||!current(trust,p,digest,ctx)||!fresh(clock,ctx,&now,&c,expires,start,&last))return 0;
 return 1;
}
