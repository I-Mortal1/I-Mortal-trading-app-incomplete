#include "receiver_control_client.h"
#include <string.h>
static uint64_t number(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|p[i];return v;}
int imortal_receiver_control_reply_decode(const uint8_t *input,size_t size,const struct imortal_receiver_result_claim *claim,
 unsigned opcode,unsigned sequence,struct imortal_receiver_control_reply *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));
 if(!input||!claim||size!=1112||opcode<1||opcode>4||!sequence||sequence>256)return 0;
 uint8_t raw[1112];memcpy(raw,input,sizeof(raw));
 if(memcmp(raw,"IMLR0001",8)||number(raw+8,4)!=opcode||number(raw+12,4)!=sequence||number(raw+16,4)!=1||number(raw+20,4)||
  memcmp(raw+32,claim->message.frame_sha256,32)||memcmp(raw+64,claim->message.request_id,16))return 0;
 struct imortal_receiver_control_reply reply={.opcode=opcode,.sequence=sequence,.expires_ms=number(raw+24,8)};
 if(reply.expires_ms>9007199254740991ULL||(opcode==4?reply.expires_ms!=0:reply.expires_ms==0))return 0;
 char *ids[]={reply.principal.account,reply.principal.agent,reply.principal.device,reply.principal.session};
 for(unsigned i=0;i<4;i++){
  const uint8_t *record=raw+80+i*258;size_t n=(size_t)number(record,2);
  if(opcode!=3){for(unsigned j=0;j<258;j++)if(record[j])return 0;continue;}
  if(!n||n>256)return 0;
  for(size_t j=0;j<n;j++)if(record[2+j]<33||record[2+j]>126)return 0;
  for(size_t j=n;j<256;j++)if(record[2+j])return 0;
  memcpy(ids[i],record+2,n);
 }
 *out=reply;return 1;
}
