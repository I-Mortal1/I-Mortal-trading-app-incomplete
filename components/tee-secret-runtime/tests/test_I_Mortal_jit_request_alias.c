/* I_Mortal public byte storage only; no keys, signers, endpoints or IO. */
#include "../treasury_jit_request.h"
#include <assert.h>
#include <string.h>
union storage { max_align_t alignment; unsigned char bytes[2048]; };
int main(void){
 union storage x;unsigned char before[sizeof(x.bytes)];unsigned checks=0;
 for(unsigned offset=0;offset<3;offset++){
  memset(x.bytes,0x51,sizeof(x.bytes));memcpy(before,x.bytes,sizeof(before));
  struct i_mortal_jit_request *input=(void *)(x.bytes+512);
  unsigned char *output=x.bytes+512+(offset==0?0:offset==1?8:128);
  assert(i_mortal_jit_request_encode(input,1,output)==0);
  assert(memcmp(x.bytes,before,sizeof(before))==0);checks++;
 }
 for(unsigned offset=0;offset<3;offset++){
  memset(x.bytes,0x51,sizeof(x.bytes));memcpy(before,x.bytes,sizeof(before));
  unsigned char *wire=x.bytes+512;
  struct i_mortal_jit_request *output=(void *)(x.bytes+512+(offset==0?0:offset==1?8:128));
  assert(i_mortal_jit_request_decode(wire,I_MORTAL_JIT_REQUEST_SIZE,1,output)==0);
  assert(memcmp(x.bytes,before,sizeof(before))==0);checks++;
 }
 struct i_mortal_jit_request request={0},decoded={0};unsigned char wire[I_MORTAL_JIT_REQUEST_SIZE];
 request.role=I_MORTAL_JIT_MANUAL_WALLET;request.authority_epoch=1;request.issued_at=1;request.expiry=61;
 memset(request.bindings,0x11,sizeof(request.bindings));
 assert(i_mortal_jit_request_encode(&request,1,wire)==1);checks++;
 assert(i_mortal_jit_request_decode(wire,sizeof(wire),1,&decoded)==1);checks++;
 assert(i_mortal_jit_request_same_scope(&request,&decoded,1)==1);checks++;
 return checks==9?0:1;
}
