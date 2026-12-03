/* I_Mortal public lifecycle regression. No transport, keys or signing. */
#include "../consume_channel_v1.h"
#include <stdio.h>
int I_Mortal_consume_request_sha256_v1(uint8_t out[32],const uint8_t in[224]){(void)out;(void)in;return 0;}
int main(void){
 unsigned cases=0;
 for(unsigned used=0;used<2;used++)for(unsigned done=0;done<2;done++)for(unsigned busy=0;busy<2;busy++){
  struct I_Mortal_consume_channel_attempt_v1 s={.used=used,.finished=done,.busy=busy};
  if(I_Mortal_consume_channel_v1_step(&s,NULL)!=-1||!s.used||!s.finished)return 1;
  uint32_t out=99;
  if(I_Mortal_consume_channel_v1_step(&s,&out)!=-1||out||!s.used||!s.finished)return 2;
  cases+=2;
  struct I_Mortal_consume_channel_attempt_v1 alias={.used=used,.finished=done,.busy=busy,.steps=77};
  if(I_Mortal_consume_channel_v1_step(&alias,&alias.steps)!=-1||!alias.used||!alias.finished||alias.steps!=77)return 6;
  cases++;
 }
 for(unsigned busy=0;busy<2;busy++){
  struct I_Mortal_consume_channel_attempt_v1 s={.busy=busy};uint32_t out=99;
  if(I_Mortal_consume_channel_v1_step(&s,&out)!=-1||out||!s.used||!s.finished)return 3;
  cases++;
 }
 uint32_t out=99;
 if(I_Mortal_consume_channel_v1_step(NULL,&out)!=-1||out)return 4;
 if(I_Mortal_consume_channel_v1_step(NULL,NULL)!=-1)return 5;
 cases+=2;
 printf("{\"title\":\"I_Mortal channel terminal lifecycle\",\"cases\":%u,\"production_ready\":false}\n",cases);
 return 0;
}
