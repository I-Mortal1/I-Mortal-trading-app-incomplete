#define _GNU_SOURCE
#include "staged_decision_v1.h"
#include <assert.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
static unsigned checks,mode,mono_calls;
#define CHECK(x) do{checks++;assert(x);}while(0)
int __real_clock_gettime(clockid_t,struct timespec *);
int __wrap_clock_gettime(clockid_t id,struct timespec *out){int r=__real_clock_gettime(id,out);mono_calls++;if(mode==22)return -1;if(mode==23&&mono_calls>1)out->tv_sec-=10;if(mode==24&&mono_calls>1)out->tv_sec+=10;return r;}
struct fixture {unsigned clocks,trusts,burns,used;uint8_t expected_key[32],digest[32];};
static int clock_port(uint64_t *n,void *v){struct fixture *f=v;f->clocks++;*n=1002;if(mode==1)return 0;if(mode==19)return 2;if(mode==8&&f->clocks>1)*n=1001;if(mode==9&&f->clocks>2)*n=1004;return 1;}
static int trust_port(struct imortal_staged_decision_profile_v1 p,const uint8_t digest[32],void *v){struct fixture *f=v;f->trusts++;CHECK(p.receipt.epoch==8&&!memcmp(digest,f->digest,32));if(mode==2|| (mode==10&&f->trusts>1))return 0;if(mode==20)return 2;if(mode==7)((uint8_t *)digest)[0]^=1;return 1;}
static int burn_port(const uint8_t key[32],const uint8_t digest[32],uint64_t expires,void *v){struct fixture *f=v;f->burns++;CHECK(!memcmp(key,f->expected_key,32)&&!memcmp(digest,f->digest,32)&&expires==1004);if(f->used)return 0;f->used=1;if(mode==3)return 0;if(mode==4)return 2;if(mode==5)((uint8_t *)key)[0]^=1;if(mode==6)((uint8_t *)digest)[0]^=1;return 1;}
struct args {struct imortal_staged_decision_attempt_v1 state;struct imortal_staged_decision_profile_v1 *p;struct imortal_staged_admission_claim_v1 *c;uint8_t *receipt;struct fixture *f;int result;};
static void *foreign(void *arg){struct args *a=arg;a->result=imortal_staged_decision_v1_verify_once(&a->state,a->p,a->c,a->receipt,160,clock_port,trust_port,burn_port,a->f);return NULL;}
int main(int argc,char **argv){CHECK(argc==2);uint8_t data[1147];FILE *file=fopen(argv[1],"rb");CHECK(file&&fread(data,1,sizeof(data),file)==sizeof(data)&&fgetc(file)==EOF&&!fclose(file));struct imortal_staged_admission_claim_v1 c;CHECK(imortal_staged_admission_claim_v1_decode(data,864,&c));struct imortal_staged_decision_profile_v1 p={.receipt.epoch=8};memcpy(p.receipt.public_key_der,data+864,91);CHECK(SHA256(p.receipt.public_key_der,91,p.receipt.fingerprint));memset(p.authority_namespace,77,32);uint8_t *receipt=data+955;
 for(mode=0;mode<25;mode++){struct imortal_staged_decision_attempt_v1 state={0};struct fixture f={0};memcpy(f.expected_key,data+1115,32);CHECK(imortal_staged_admission_claim_v1_digest(&c,f.digest));struct imortal_staged_decision_profile_v1 copy=p;uint8_t r[160];memcpy(r,receipt,160);mono_calls=0;
  if(mode==11){memset(copy.authority_namespace,0,32);} if(mode==15){r[96]^=1;} if(mode==16){copy.receipt.epoch++;} if(mode==21){r[0]^=1;}
  int result;
  if(mode==17){struct args a={.p=&copy,.c=&c,.receipt=r,.f=&f};pthread_t t;CHECK(!pthread_create(&t,NULL,foreign,&a));CHECK(!pthread_join(t,NULL));result=a.result;CHECK(atomic_load(&a.state.used)==1);}
  else result=imortal_staged_decision_v1_verify_once(&state,&copy,&c,r,160,mode==12?NULL:clock_port,mode==13?NULL:trust_port,mode==14?NULL:burn_port,&f);
  CHECK(result==(mode==0||mode==18));
  unsigned clocks=f.clocks,trusts=f.trusts,burns=f.burns;
  if(mode!=17){CHECK(!imortal_staged_decision_v1_verify_once(&state,&p,&c,receipt,160,clock_port,trust_port,burn_port,&f));CHECK(f.clocks==clocks&&f.trusts==trusts&&f.burns==burns);}
  if(result){CHECK(f.used&&f.burns==1&&f.trusts==2&&f.clocks==4);struct imortal_staged_decision_attempt_v1 again={0};CHECK(!imortal_staged_decision_v1_verify_once(&again,&p,&c,receipt,160,clock_port,trust_port,burn_port,&f));CHECK(f.burns==2&&f.used);}
  if(mode==3||mode==4||mode==5||mode==6||mode==9||mode==10)CHECK(f.used&&f.burns==1);
  if(mode==1||mode==2||mode==7||mode==8||mode==11||mode==12||mode==13||mode==14||mode==15||mode==16||mode==17||mode==19||mode==20||mode==21||mode==22||mode==23||mode==24)CHECK(!f.burns);
 }
 mode=0;CHECK(!imortal_staged_decision_v1_verify_once(NULL,&p,&c,receipt,160,clock_port,trust_port,burn_port,NULL));
 printf("{\"checks\":%u,\"passed\":true}\n",checks);return 0;}


