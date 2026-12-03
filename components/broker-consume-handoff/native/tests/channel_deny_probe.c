/* I_Mortal unsupported-platform denial fixture; no peer emulator or fallback. */
#include "../consume_channel_v1.h"
#include <stdio.h>
int main(void){
 struct I_Mortal_consume_channel_attempt_v1 state={0};
 struct I_Mortal_consume_channel_pin_v1 pin={.device=1,.inode=2,.creator_pid=1234,.creator_uid=1000,.creator_gid=1000,
  .writer_pid=5678,.writer_uid=1000,.writer_gid=1000,.timeout_ms=256,.consumer_binding={5}};
 struct I_Mortal_consume_request_v1 r={.epoch=7,.started=1700000000,.expires=1700000005,
  .authority_namespace={1},.reservation_key={2},.claim_digest={3},.challenge={4},.consumer_binding={5}};
 unsigned cases=0;
 for(unsigned mask=0;mask<8;mask++){
  if(I_Mortal_consume_channel_v1_begin(mask&1?&state:NULL,mask&2?&pin:NULL,mask&4?&r:NULL))return 1;
  cases++;
 }
 for(unsigned mask=0;mask<4;mask++){
  uint32_t out=99;if(I_Mortal_consume_channel_v1_step(mask&1?&state:NULL,mask&2?&out:NULL)!=-1)return 2;
  if((mask&2)&&out)return 3;cases++;
 }
 for(unsigned phase=0;phase<4;phase++){
  state.used=phase;state.finished=0;uint32_t out=99;
  if(I_Mortal_consume_channel_v1_step(&state,&out)!=-1||out)return 4;cases++;
 }
 printf("{\"title\":\"I_Mortal unsupported native channel denial\",\"cases\":%u,\"production_ready\":false}\n",cases);return 0;
}
