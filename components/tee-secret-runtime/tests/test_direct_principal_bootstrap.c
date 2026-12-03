#define _POSIX_C_SOURCE 200809L
/* Operator fixture: reads public packet/profile BEFORE guard initialization. */
#include "receiver_principal.h"
#include <openssl/sha.h>
#include "runtime_guard.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned mode,clocks,currents;static uint64_t now;
static uint64_t number(const uint8_t *p,unsigned size){uint64_t n=0;for(unsigned i=0;i<size;i++)n=(n<<8)|p[i];return n;}
static int clock_port(uint64_t *value,void *context){(void)context;clocks++;*value=mode==19&&clocks>2?now-1:mode==20?now+20:now;return 1;}
static int admission(struct imortal_registry_profile p,void *context){(void)p;(void)context;return mode!=16;}
static int current(struct imortal_receiver_result_claim c,const uint8_t digest[32],void *context){(void)c;(void)digest;(void)context;currents++;return mode!=17&&!(mode==18&&currents>1);}
int main(int argc,char **argv){
 assert(argc==3);mode=(unsigned)atoi(argv[2]);uint8_t claim[352],packet[1296],bootstrap[1336];struct imortal_registry_profile profile={0};
 FILE *f=fopen(argv[1],"rb");assert(f&&fread(claim,1,352,f)==352&&fread(bootstrap,1,1336,f)==1336&&fread(profile.public_key_der,1,91,f)==91&&fgetc(f)==EOF);assert(!fclose(f));profile.public_key_length=91;
 strcpy(profile.key_version,"projects/fixture/locations/global/keyRings/fixture/cryptoKeys/model-principal/cryptoKeyVersions/1");
 memcpy(packet,bootstrap+40,1296);
 struct imortal_receiver_result_claim c={.started_at=number(claim,8),.message={.started_at=number(claim+8,8)}};
 memcpy(c.parent_nonce,claim+16,32);memcpy(c.channel_binding,claim+48,32);memcpy(c.message.workload,claim+80,32);memcpy(c.message.peer_digest,claim+112,32);memcpy(c.message.account,claim+144,32);memcpy(c.message.session,claim+176,32);memcpy(c.message.frame_sha256,claim+208,32);memcpy(c.message.request_id,claim+240,16);memcpy(c.message.nonce,claim+256,32);memcpy(c.message.role_bindings[0],claim+288,32);memcpy(c.message.role_bindings[1],claim+320,32);
 uint8_t encoded[352];assert(imortal_receiver_principal_claim(&c,encoded)&&!memcmp(claim,encoded,352));now=c.started_at+1;uint8_t digest[32];assert(SHA256(encoded,352,digest)&&!memcmp(bootstrap,"IMPB0001",8)&&!memcmp(bootstrap+8,digest,32));
 struct imortal_receiver_principal result;assert(!imortal_receiver_principal_verify(&c,&profile,packet,1296,clock_port,admission,current,NULL,&result));
 if(mode>=1&&mode<=8){uint8_t *p[]={c.parent_nonce,c.channel_binding,c.message.workload,c.message.peer_digest,c.message.account,c.message.session,c.message.frame_sha256,c.message.request_id};p[mode-1][0]^=1;}
 if(mode==9)packet[100]^=1;
 if(mode==10)packet[81]=0;
 if(mode==11)packet[20]=1;
 if(mode==12)packet[1295]^=1;
 if(mode==13)packet[1112+72]^=1;
 if(mode==14)profile.key_version[strlen(profile.key_version)-1]='2';
 if(mode==15)profile.public_key_der[20]^=1;
 if(mode==21)memcpy(c.message.role_bindings[1],c.message.role_bindings[0],32);
 if(mode==22)memcpy(c.parent_nonce,c.message.nonce,32);
 assert(!imortal_runtime_guard_init());
 int accepted=imortal_receiver_principal_verify(&c,&profile,packet,mode==23?1295:1296,
  mode==24?NULL:clock_port,mode==25?NULL:admission,mode==26?NULL:current,NULL,&result);
 if(mode==27||mode==28){
  struct imortal_receiver_principal_mapper mapper={.profile=profile,.clock=clock_port,.admission=admission,.current=mode==28?NULL:current};
  memcpy(mapper.projection,packet,1296);accepted=imortal_receiver_principal_resolve(c,&result,&mapper);
 }
 assert(accepted==(mode==0||mode==27));
 if(accepted){assert(!strcmp(result.account,"account")&&!strcmp(result.agent,"agent")&&!strcmp(result.device,"device")&&!strcmp(result.session,"session"));}
 else{struct imortal_receiver_principal zero={0};assert(!memcmp(&result,&zero,sizeof(result)));}
 return 0;
}
