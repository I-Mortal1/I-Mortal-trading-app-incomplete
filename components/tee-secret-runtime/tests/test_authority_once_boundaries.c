/* I_Mortal public negative staging/verification boundaries, no signing keys. */
#include "control_approval.h"
#include "control_authority_context.h"
#include "control_nonce_request.h"
#include <stdio.h>
#include <string.h>
int main(void){
 unsigned cases=0;
 struct imortal_control_approval approval={.used=1,.profile={.epoch=77}};
 if(imortal_control_approval_begin(&approval,NULL,NULL,0,NULL,NULL,NULL)||!approval.finished||approval.profile.epoch!=77)return 1;
 cases++;
 struct imortal_control_authority_exchange exchange={.used=1,.steps=77};
 if(imortal_control_authority_exchange_begin(&exchange,NULL,NULL,NULL,0,0,0,0,NULL)||!exchange.finished||exchange.steps!=77)return 2;
 cases++;
 exchange=(struct imortal_control_authority_exchange){.used=1,.steps=77};
 if(imortal_control_authority_guarded_begin(&exchange,NULL)||!exchange.finished||exchange.steps!=77)return 3;
 cases++;
 struct imortal_control_authority_context context={.used=1,.ready=1,.operation=77};
 if(imortal_control_authority_context_stage(&context,NULL,NULL,NULL,0,0,0,0,NULL)||context.ready||context.operation!=77)return 4;
 cases++;
 for(unsigned used=0;used<2;used++)for(unsigned finished=0;finished<2;finished++){
  approval=(struct imortal_control_approval){.used=used,.finished=finished,.profile={.epoch=77}};
  if(imortal_control_approval_verify(&approval,NULL,0,NULL)||!approval.used||!approval.finished||approval.profile.epoch!=77)return 5;
  cases++;
  approval=(struct imortal_control_approval){.used=used,.finished=finished,.profile={.epoch=77}};
  if(imortal_control_approval_verify(&approval,NULL,0,&approval.profile.epoch)||!approval.used||!approval.finished||approval.profile.epoch!=77)return 6;
  cases++;
  approval=(struct imortal_control_approval){.used=used,.finished=finished,.profile={.epoch=77}};
  union {uint64_t aligned;unsigned char bytes[120];}wire;memset(&wire,0x5a,sizeof(wire));
  unsigned char before[120];memcpy(before,wire.bytes,120);
  if(imortal_control_approval_verify(&approval,wire.bytes,120,&wire.aligned)||!approval.used||!approval.finished||memcmp(before,wire.bytes,120))return 7;
  cases++;
  approval=(struct imortal_control_approval){.used=used,.finished=finished,.profile={.epoch=77}};
  uint64_t expires=99;
  if(imortal_control_approval_verify(&approval,NULL,0,&expires)||expires||!approval.used||!approval.finished)return 11;
  cases++;
  approval=(struct imortal_control_approval){.used=used,.finished=finished,.profile={.epoch=77}};approval.request[0]=0x5a;expires=99;
  if(imortal_control_approval_verify(&approval,approval.request,120,&expires)||expires||!approval.used||!approval.finished||approval.request[0]!=0x5a)return 12;
  cases++;
 }
 struct imortal_control_nonce_attempt nonce={0};
 if(imortal_control_nonce_request(&nonce,NULL,NULL,0,NULL)||!nonce.used)return 8;
 unsigned char out[132];memset(out,99,sizeof(out));
 if(imortal_control_nonce_request(&nonce,NULL,NULL,0,out))return 9;
 for(unsigned i=0;i<132;i++)if(out[i])return 10;
 cases+=2;
 printf("{\"title\":\"I_Mortal authority once boundaries\",\"cases\":%u,\"production_ready\":false}\n",cases);return 0;
}
