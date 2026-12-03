#define _GNU_SOURCE
#include "control_authority_reply.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>
int main(void){
 struct imortal_control_authority_reply s;
 unsigned char request[132]={0};
 struct imortal_control_authority_channel p={0};
 /* A duplicate begin must retire even an otherwise waiting attempt. */
 memset(&s,0,sizeof(s));s.used=1;
 assert(!imortal_control_authority_reply_begin(&s,&p,1,1,1,request));
 assert(s.finished==1);
 /* Output may not erase state, including partial overlaps from either side. */
 union { struct imortal_control_authority_reply align; unsigned char bytes[sizeof(s)+240]; } arena;
 for(unsigned i=0;i<3;i++){
  memset(&arena,0x5a,sizeof(arena));
  struct imortal_control_authority_reply *state=(void *)(arena.bytes+120);
  memset(state,0,sizeof(*state));state->used=1;
  unsigned char *out=i==0?(unsigned char *)state:i==1?arena.bytes+1:(unsigned char *)state+sizeof(*state)-1;
  assert(imortal_control_authority_reply_step(state,out)==-1);
  assert(state->used==1&&state->finished==1);
 }
 memset(&s,0,sizeof(s));
 assert(!imortal_control_authority_reply_begin(&s,(const void *)&s,1,1,1,request));
 assert(s.used==1&&s.finished==1);
 memset(&s,0,sizeof(s));
 assert(!imortal_control_authority_reply_begin(&s,&p,1,1,1,(const void *)&s));
 assert(s.used==1&&s.finished==1);
 return 0;
}
