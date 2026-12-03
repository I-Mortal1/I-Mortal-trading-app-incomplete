/* I_Mortal denial-only check: no keys, accepted guards or signing authority. */
#define _GNU_SOURCE
#include "ed25519_core.h"
#include "worker.h"
#include <string.h>
#include <sys/mman.h>

static unsigned touched;
int __wrap_imortal_runtime_guard_check(void){touched++;return -1;}
static int authority(enum imortal_engine_phase phase,struct imortal_engine_operation op,void *ctx){
 (void)phase;(void)op;(void)ctx;touched++;return 0;
}
static int zero(const unsigned char *p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return 0;return 1;}
static int recovery_load(struct imortal_worker_recovery *p,void *c){(void)p;(void)c;touched++;return 0;}
static int recovery_current(struct imortal_worker_recovery p,void *c){(void)p;(void)c;touched++;return 0;}
int main(void){
 struct imortal_engine_operation op={0};struct imortal_storage_policy policy={0};
 unsigned char key[32],pub[32],sig[64],aad[IMORTAL_SEAL_AAD],sealed[IMORTAL_SEALED_MAX];size_t length=sizeof(sealed);
 if(imortal_ed25519_init(authority,NULL)!=-1||touched)return 1;
 if(imortal_ed25519_init(NULL,NULL)!=-1||touched)return 2;
 if(imortal_ed25519_storage_configure(&policy,NULL,NULL,NULL,NULL,NULL)!=-1||touched)return 3;
 memset(key,0xa5,sizeof(key));memset(pub,0xa5,sizeof(pub));
 if(imortal_ed25519_generate(&op,key,pub)!=-1||!zero(key,sizeof(key))||!zero(pub,sizeof(pub))||touched)return 4;
 memset(sig,0xa5,sizeof(sig));
 if(imortal_ed25519_sign(&op,(const unsigned char *)"public",6,sig)!=-1||!zero(sig,sizeof(sig))||touched)return 5;
 memset(aad,0xa5,sizeof(aad));
 if(imortal_ed25519_seal_aad(&op,1,aad)!=-1||!zero(aad,sizeof(aad))||touched)return 6;
 memset(sealed,0xa5,sizeof(sealed));
 if(imortal_ed25519_seal(&op,1,sealed,&length)!=-1||length||!zero(sealed,sizeof(sealed))||touched)return 7;
 if(imortal_ed25519_restore(&op,(const unsigned char *)"public",6)!=-1||touched)return 8;
 /* Only our own empty inaccessible page: no file/private memory is mapped.
  * Any pre-gate input dereference would fault, rather than silently pass. */
 void *blocked=mmap(NULL,4096,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(blocked==MAP_FAILED)return 90;
 if(imortal_ed25519_worker_run(-1,blocked,authority,NULL)!=-1||touched)return 9;
 if(imortal_ed25519_worker_run_protected(-1,blocked,authority,NULL,blocked)!=-1||touched)return 10;
 if(imortal_ed25519_worker_run_recovered(-1,blocked,authority,NULL,blocked,recovery_load,recovery_current,NULL)!=-1||touched)return 11;
 if(munmap(blocked,4096))return 91;
 memset(key,0xa5,sizeof(key));
 if(imortal_ed25519_generate(NULL,key,NULL)!=-1||!zero(key,sizeof(key))||touched)return 12;
 memset(pub,0xa5,sizeof(pub));
 if(imortal_ed25519_generate(NULL,NULL,pub)!=-1||!zero(pub,sizeof(pub))||touched)return 13;
 length=123;
 if(imortal_ed25519_seal(NULL,1,NULL,&length)!=-1||length||touched)return 14;
 memset(sealed,0xa5,sizeof(sealed));
 if(imortal_ed25519_seal(NULL,1,sealed,NULL)!=-1||!zero(sealed,sizeof(sealed))||touched)return 15;
 return 0;
}
