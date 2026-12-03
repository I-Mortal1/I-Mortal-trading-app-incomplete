/* I_Mortal public-only native codec test. Hashes public vectors; never signs. */
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#endif
#include "../consume_codec_v1.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <openssl/sha.h>
#endif
static unsigned cases,hash_fault,hash_calls;
static void check(int ok){cases++;if(!ok){fprintf(stderr,"I_Mortal public codec case %u failed\n",cases);exit(2);}}
static int empty(const uint8_t *p,size_t n){unsigned v=0;for(size_t i=0;i<n;i++)v|=p[i];return v==0;}
static int actual_hash(uint8_t out[32],const uint8_t in[224]){
#ifdef _WIN32
 BCRYPT_ALG_HANDLE algorithm=NULL;
 if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,NULL,0)<0)return 0;
 NTSTATUS result=BCryptHash(algorithm,NULL,0,(PUCHAR)in,224,out,32);
 BCryptCloseAlgorithmProvider(algorithm,0);return result>=0;
#else
 return SHA256(in,224,out)!=NULL;
#endif
}
int I_Mortal_consume_request_sha256_v1(uint8_t out[32],const uint8_t in[224]){
 hash_calls++;
 if(hash_fault==1)return 0;
 if(hash_fault==2)return -1;
 if(hash_fault==3)return 2;
 if(hash_fault==4)((uint8_t *)(uintptr_t)in)[0]^=0x80;
 if(hash_fault==5){memset(out,0xa5,32);return 1;}
 if(hash_fault==6){int ok=actual_hash(out,in);((uint8_t *)(uintptr_t)in)[0]^=0x80;return ok;}
 return actual_hash(out,in);
}
static struct I_Mortal_consume_request_v1 request(void){
 struct I_Mortal_consume_request_v1 r={0};r.epoch=7;r.started=1700000000;r.expires=1700000005;
 r.authority_namespace[0]=1;r.reservation_key[0]=2;r.claim_digest[0]=3;r.challenge[0]=4;r.consumer_binding[0]=5;return r;
}
static void report(uint8_t out[224],const struct I_Mortal_consume_request_v1 *r,unsigned kind){
 uint8_t in[224],hash[32];check(I_Mortal_consume_request_v1_encode(in,r));check(actual_hash(hash,in));
 memset(out,0,224);memcpy(out,"I_MORTAL:CONSUME-REPORT:V1",sizeof("I_MORTAL:CONSUME-REPORT:V1"));
 memcpy(out+32,hash,32);memcpy(out+64,r->reservation_key,32);memcpy(out+96,r->claim_digest,32);
 memcpy(out+128,r->challenge,32);memcpy(out+160,r->consumer_binding,32);
 for(unsigned i=0;i<8;i++)out[199-i]=(uint8_t)(r->epoch>>(8*i));
 for(unsigned i=0;i<4;i++)out[203-i]=(uint8_t)(kind>>(8*i));
}
static void printhex(const uint8_t *p,size_t n){for(size_t i=0;i<n;i++)printf("%02x",p[i]);}
int main(int argc,char **argv){
 struct I_Mortal_consume_request_v1 r=request();uint8_t encoded[224],reply[224],reports[3][224];uint32_t outcome=0;
 check(I_Mortal_consume_request_v1_encode(encoded,&r));check(I_Mortal_consume_request_v1_match(&r,encoded,224));
 for(unsigned kind=1;kind<=3;kind++)report(reports[kind-1],&r,kind);
 if(argc==2&&!strcmp(argv[1],"--check-go")){
  uint8_t frames[896];check(fread(frames,1,sizeof(frames),stdin)==sizeof(frames));check(fgetc(stdin)==EOF);
  check(I_Mortal_consume_request_v1_match(&r,frames,224));
  for(unsigned i=0;i<3;i++){outcome=0;check(I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,frames+224*(i+1),224)&&outcome==i+1);}
  printf("{\"title\":\"I_Mortal Go-to-native public codec interoperability\",\"cases\":%u,\"production_ready\":false}\n",cases);return 0;
 }
 check(argc==1);memcpy(reply,reports[0],224);
 for(unsigned i=0;i<224;i++){
  uint8_t changed[224];memcpy(changed,encoded,224);changed[i]^=0x80;
  check(!I_Mortal_consume_request_v1_match(&r,changed,224));
  memcpy(changed,reply,224);changed[i]^=0x80;outcome=99;
  check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,changed,224)&&!outcome);
 }
 for(size_t n=0;n<224;n++){
  check(!I_Mortal_consume_request_v1_match(&r,encoded,n));outcome=99;
  check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,reply,n)&&!outcome);
 }
 uint8_t large[512]={0};memcpy(large,reply,224);outcome=99;
 check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,large,225)&&!outcome);
 check(!I_Mortal_consume_request_v1_match(&r,large,225));
 check(!I_Mortal_consume_request_v1_match(&r,reply,224));outcome=99;
 check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,encoded,224)&&!outcome);
 for(unsigned kind=1;kind<=3;kind++){outcome=0;check(I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,reports[kind-1],224)&&outcome==kind);}
 for(unsigned i=0;i<12;i++){
  struct I_Mortal_consume_request_v1 bad=r;
  switch(i){case 0:bad.epoch=0;break;case 1:bad.epoch=(uint64_t)1<<63;break;case 2:bad.started=0;break;
   case 3:bad.expires=bad.started;break;case 4:bad.expires=bad.started-1;break;case 5:bad.expires=bad.started+6;break;
   case 6:bad.started=253402300799ULL;bad.expires=253402300800ULL;break;
   case 7:memset(bad.authority_namespace,0,32);break;case 8:memset(bad.reservation_key,0,32);break;
   case 9:memset(bad.claim_digest,0,32);break;case 10:memset(bad.challenge,0,32);break;case 11:memset(bad.consumer_binding,0,32);break;}
  uint8_t out[224];memset(out,0xa5,224);check(!I_Mortal_consume_request_v1_encode(out,&bad)&&empty(out,224));
  check(!I_Mortal_consume_request_v1_match(&bad,encoded,224));outcome=99;
  check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&bad,reply,224)&&!outcome);
 }
 for(unsigned i=0;i<8;i++){
  struct I_Mortal_consume_request_v1 other=r;
  switch(i){case 0:other.authority_namespace[0]++;break;case 1:other.reservation_key[0]++;break;
   case 2:other.claim_digest[0]++;break;case 3:other.challenge[0]++;break;case 4:other.consumer_binding[0]++;break;
   case 5:other.epoch++;break;case 6:other.started++;break;case 7:other.expires--;break;}
  outcome=99;check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&other,reply,224)&&!outcome);
 }
 for(hash_fault=1;hash_fault<=6;hash_fault++){outcome=99;check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,reply,224)&&!outcome);}
 hash_fault=0;
 union {struct I_Mortal_consume_request_v1 context;uint8_t bytes[224];} aliased;
 memset(&aliased,0,sizeof(aliased));aliased.context=r;uint8_t before[224];memcpy(before,aliased.bytes,224);
 check(!I_Mortal_consume_request_v1_encode(aliased.bytes,&aliased.context)&&!memcmp(before,aliased.bytes,224));
 union {uint64_t alignment;uint8_t bytes[224];} wire;memcpy(wire.bytes,reply,224);memcpy(before,wire.bytes,224);
 check(!I_Mortal_consume_unsigned_report_v1_parse((uint32_t *)wire.bytes,&r,wire.bytes,224)&&!memcmp(before,wire.bytes,224));
 memcpy(before,aliased.bytes,224);
 check(!I_Mortal_consume_unsigned_report_v1_parse((uint32_t *)aliased.bytes,&aliased.context,reply,224)&&!memcmp(before,aliased.bytes,224));
 outcome=99;check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,NULL,reply,224)&&!outcome);
 outcome=99;check(!I_Mortal_consume_unsigned_report_v1_parse(&outcome,&r,NULL,224)&&!outcome);
 check(!I_Mortal_consume_unsigned_report_v1_parse(NULL,&r,reply,224));
 printf("{\"title\":\"I_Mortal native unsigned codec probe\",\"public_cases\":%u,\"request_hex\":\"",cases);printhex(encoded,224);
 printf("\",\"reports_hex\":[");for(unsigned i=0;i<3;i++){printf(i?",\"":"\"");printhex(reports[i],224);printf("\"");}
 printf("],\"public_hash_calls\":%u,\"production_ready\":false}\n",hash_calls);return 0;
}
