#include "staged_receipt_v1.h"
#include <assert.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
static unsigned checks;
#define CHECK(x) do{checks++;assert(x);}while(0)
int main(int argc,char **argv){CHECK(argc==2);uint8_t data[1115];FILE *f=fopen(argv[1],"rb");CHECK(f&&fread(data,1,sizeof(data),f)==sizeof(data)&&fgetc(f)==EOF&&!fclose(f));struct imortal_staged_admission_claim_v1 claim;CHECK(imortal_staged_admission_claim_v1_decode(data,864,&claim));struct imortal_staged_receipt_profile_v1 p={.epoch=8};memcpy(p.public_key_der,data+864,91);CHECK(SHA256(p.public_key_der,91,p.fingerprint));uint8_t *receipt=data+955;CHECK(imortal_staged_receipt_v1_verify(&p,&claim,receipt,160,1001));CHECK(imortal_staged_receipt_v1_verify(&p,&claim,receipt,160,1003));CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,receipt,160,1000));CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,receipt,160,1004));CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,receipt,160,0));CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,receipt,160,UINT64_MAX));
 for(unsigned i=0;i<160;i++)for(unsigned bit=0;bit<8;bit++){uint8_t bad[160];memcpy(bad,receipt,160);bad[i]^=(uint8_t)(1u<<bit);CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,bad,160,1002));}
 for(unsigned n=0;n<160;n++){CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,receipt,n,1002));}
 CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,receipt,161,1002));
 for(unsigned i=0;i<91;i++){struct imortal_staged_receipt_profile_v1 bad=p;bad.public_key_der[i]^=1;CHECK(!imortal_staged_receipt_v1_verify(&bad,&claim,receipt,160,1002));CHECK(SHA256(bad.public_key_der,91,bad.fingerprint));CHECK(!imortal_staged_receipt_v1_verify(&bad,&claim,receipt,160,1002));}
 for(unsigned i=0;i<32;i++){struct imortal_staged_receipt_profile_v1 bad=p;bad.fingerprint[i]^=1;CHECK(!imortal_staged_receipt_v1_verify(&bad,&claim,receipt,160,1002));}
 struct imortal_staged_receipt_profile_v1 wrong=p;wrong.epoch++;CHECK(!imortal_staged_receipt_v1_verify(&wrong,&claim,receipt,160,1002));claim.policy[0]^=1;CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,receipt,160,1002));claim.policy[0]^=1;
 CHECK(!imortal_staged_receipt_v1_verify(NULL,&claim,receipt,160,1002));CHECK(!imortal_staged_receipt_v1_verify(&p,NULL,receipt,160,1002));CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,NULL,160,1002));
 /* Independent signed negative vectors: issued before claim; after now;
  * expiry beyond claim; zero-width; wrong purpose; wrong key; high-S. */
 for(unsigned i=0;i<7;i++){char name[4096];CHECK(snprintf(name,sizeof(name),"%s.%u",argv[1],i)>0);f=fopen(name,"rb");uint8_t bad[160];CHECK(f&&fread(bad,1,160,f)==160&&fgetc(f)==EOF&&!fclose(f));CHECK(!imortal_staged_receipt_v1_verify(&p,&claim,bad,160,1002));}
 printf("{\"checks\":%u,\"passed\":true}\n",checks);return 0;}

