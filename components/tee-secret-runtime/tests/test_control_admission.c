#include "control_admission.h"
#include <assert.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned hash_failure;
unsigned char *__real_SHA256(const unsigned char *,size_t,unsigned char *);
unsigned char *__wrap_SHA256(const unsigned char *data,size_t size,unsigned char *out){if(hash_failure){if(out)memset(out,0x7b,32);return NULL;}return __real_SHA256(data,size,out);}
static unsigned checks;
#define CHECK(v) do{checks++;assert(v);}while(0)
static uint64_t number(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=v<<8|p[i];return v;}
static int zero(const void *p,size_t n){const unsigned char *b=p;unsigned v=0;for(size_t i=0;i<n;i++)v|=b[i];return v==0;}
static void denied(struct imortal_control_admission a,const struct imortal_control_approval_profile *p){uint8_t wire[448],hash[32],request[132],nonce[32];memset(nonce,1,32);memset(wire,9,448);memset(hash,9,32);memset(request,9,132);CHECK(!imortal_control_admission_encode(&a,p,wire)&&zero(wire,448));CHECK(!imortal_control_admission_digest(&a,p,hash)&&zero(hash,32));CHECK(!imortal_control_admission_request(&a,p,1,nonce,request)&&zero(request,132));}
int main(int argc,char **argv){
 CHECK(argc==3);unsigned index=(unsigned)atoi(argv[2]);uint8_t data[855];FILE *f=fopen(argv[1],"rb");CHECK(f&&fread(data,1,855,f)==855&&!fclose(f));
 struct imortal_control_approval_profile p={0};memcpy(p.public_key_der,data,91);memcpy(p.authority_sha256,data+91,32);memcpy(p.channel_key_sha256,data+123,32);memcpy(p.channel_binding_sha256,data+155,32);p.epoch=number(data+187,8);p.actor_pid=(uint32_t)number(data+195,4);p.actor_uid=(uint32_t)number(data+199,4);p.creator_pid=(uint32_t)number(data+203,4);p.creator_uid=(uint32_t)number(data+207,4);
 const uint8_t *wire=data+211,*expected=data+659,*nonce=data+691,*request=data+723;struct imortal_control_admission a;uint8_t encoded[448],digest[32],built[132];
 CHECK(imortal_control_admission_decode(wire,448,&p,&a));CHECK(imortal_control_admission_encode(&a,&p,encoded)&&!memcmp(encoded,wire,448));CHECK(imortal_control_admission_digest(&a,&p,digest)&&!memcmp(digest,expected,32));CHECK(imortal_control_admission_request(&a,&p,(unsigned)number(request+16,4),nonce,built)&&!memcmp(built,request,132));
 if(index==3){const char expected_hex[]="b0196fe05e6a484b7aad7c6a887038bf7807a5073261085b1a2d2b94b8f1b9b4";char hex[65];for(unsigned i=0;i<32;i++)assert(snprintf(hex+i*2,3,"%02x",digest[i])==2);CHECK(!strcmp(hex,expected_hex));}
 for(unsigned i=0;i<448;i++){uint8_t changed[448],canonical[448],hash[32];memcpy(changed,wire,448);changed[i]^=1;struct imortal_control_admission decoded;memset(&decoded,9,sizeof(decoded));int ok=imortal_control_admission_decode(changed,448,&p,&decoded);if(!ok)CHECK(zero(&decoded,sizeof(decoded)));else{CHECK(imortal_control_admission_encode(&decoded,&p,canonical)&&!memcmp(canonical,changed,448));CHECK(imortal_control_admission_digest(&decoded,&p,hash)&&memcmp(hash,expected,32));}}
 for(unsigned n=0;n<448;n++){struct imortal_control_admission denied;memset(&denied,9,sizeof(denied));CHECK(!imortal_control_admission_decode(wire,n,&p,&denied)&&zero(&denied,sizeof(denied)));}
 uint8_t extra[449];memcpy(extra,wire,448);extra[448]=0;struct imortal_control_admission invalid;CHECK(!imortal_control_admission_decode(extra,449,&p,&invalid)&&zero(&invalid,sizeof(invalid)));
 for(unsigned i=440;i<448;i++)for(unsigned v=1;v<256;v++){memcpy(encoded,wire,448);encoded[i]=(uint8_t)v;CHECK(!imortal_control_admission_decode(encoded,448,&p,&invalid)&&zero(&invalid,sizeof(invalid)));}
 for(unsigned i=0;i<6;i++){struct imortal_control_admission bad=a;bad.root.namespace_inode[i]=0;denied(bad,&p);}
 for(unsigned i=0;i<10;i++){struct imortal_control_admission bad=a;uint8_t *fields[]={bad.boot_id,bad.image_manifest,bad.native_elf,bad.configuration,bad.policy_binding,bad.compiled_ports,bad.channel_binding,bad.authority_policy,bad.claim,bad.guardian};memset(fields[i],0,32);denied(bad,&p);}
 for(unsigned i=0;i<23;i++){struct imortal_control_admission bad=a;
 switch(i){case 0:bad.root.role=2;break;case 1:bad.root.uid=0;break;case 2:bad.root.gid=0;break;case 3:bad.actor_pid=0;break;case 4:bad.actor_pid=0x80000000;break;case 5:bad.creator_pid=0;break;case 6:bad.creator_pid=0x80000000;break;case 7:bad.creator_pid=bad.actor_pid;break;case 8:bad.creator_uid=0;break;case 9:bad.root.root_device=0;break;case 10:bad.root.root_inode=0;break;case 11:bad.process_start_ticks=0;break;case 12:bad.process_start_ticks=(uint64_t)1<<63;break;case 13:bad.epoch=0;break;case 14:bad.epoch=(uint64_t)1<<63;break;case 15:bad.startup_ms=249;break;case 16:bad.total_ms=15001;break;case 17:bad.total_ms=999;break;case 18:bad.actor_pid++;break;case 19:bad.creator_pid++;break;case 20:bad.creator_uid++;break;case 21:bad.epoch++;break;case 22:bad.channel_binding[0]^=1;break;default:abort();}denied(bad,&p);}
 uint8_t empty[32]={0};memset(built,9,132);CHECK(!imortal_control_admission_request(&a,&p,1,empty,built)&&zero(built,132));memset(built,9,132);CHECK(!imortal_control_admission_request(&a,&p,0,nonce,built)&&zero(built,132));memset(built,9,132);CHECK(!imortal_control_admission_request(&a,&p,4,nonce,built)&&zero(built,132));
 CHECK(!imortal_control_admission_encode(NULL,&p,encoded)&&zero(encoded,448));CHECK(!imortal_control_admission_decode(wire,448,NULL,&invalid)&&zero(&invalid,sizeof(invalid)));CHECK(!imortal_control_admission_digest(&a,NULL,digest)&&zero(digest,32));
 hash_failure=1;memset(digest,9,32);CHECK(!imortal_control_admission_digest(&a,&p,digest)&&zero(digest,32));memset(built,9,132);CHECK(!imortal_control_admission_request(&a,&p,1,nonce,built)&&zero(built,132));hash_failure=0;
 printf("{\"checks\":%u,\"passed\":true}\n",checks);return 0;
}
