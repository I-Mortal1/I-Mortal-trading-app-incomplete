#include "receiver_control.h"
#include <string.h>
static uint32_t number(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static void put(uint8_t *p,uint64_t value,unsigned count){for(unsigned i=0;i<count;i++)p[count-i-1]=(uint8_t)(value>>(8*i));}
int imortal_receiver_control_decode(const uint8_t *input,size_t size,const struct imortal_receiver_result_claim *claim,unsigned *opcode,unsigned *sequence){
 if(!opcode||!sequence)return 0;
 *opcode=0;*sequence=0;
 if(!input||!claim||size!=96)return 0;
 uint8_t copy[96];memcpy(copy,input,96);unsigned op=number(copy+8),seq=number(copy+12);
 if(memcmp(copy,"IMLC0001",8)||op<1||op>4||!seq||seq>256||memcmp(copy+16,claim->message.frame_sha256,32)||
  memcmp(copy+48,claim->message.request_id,16)||memcmp(copy+64,claim->channel_binding,32))return 0;
 *opcode=op;*sequence=seq;return 1;
}
int imortal_receiver_control_encode(unsigned opcode,unsigned sequence,uint64_t expires_ms,const struct imortal_receiver_result_claim *claim,
 const struct imortal_receiver_principal *principal,uint8_t output[1112]){
 if(!output)return 0;
 memset(output,0,1112);
 if(!claim||opcode<1||opcode>4||!sequence||sequence>256||expires_ms>9007199254740991ULL||
  (opcode==4?expires_ms!=0:expires_ms==0)||(opcode==3)!=!!principal)return 0;
 uint8_t copy[1112]={0};memcpy(copy,"IMLR0001",8);put(copy+8,opcode,4);put(copy+12,sequence,4);put(copy+16,1,4);
 put(copy+24,expires_ms,8);memcpy(copy+32,claim->message.frame_sha256,32);memcpy(copy+64,claim->message.request_id,16);
 if(principal){const char *ids[]={principal->account,principal->agent,principal->device,principal->session};
  for(unsigned i=0;i<4;i++){size_t n=0;while(n<257&&ids[i][n]){unsigned char c=(unsigned char)ids[i][n];if(c<33||c>126)return 0;n++;}
   if(!n||n>256)return 0;
   put(copy+80+i*258,n,2);memcpy(copy+82+i*258,ids[i],n);
  }
 }
 memcpy(output,copy,1112);return 1;
}
