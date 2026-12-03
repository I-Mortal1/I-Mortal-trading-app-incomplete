/* I_Mortal Python/native PUBLIC-vector interop, not acceptance or signing. */
#include "treasury_jit_request.h"
#include "public_vectors.h"
#include <stdio.h>
#include <string.h>
_Static_assert(I_MORTAL_JIT_MANUAL_WALLET==1&&I_MORTAL_JIT_AGENT_TRADE==2&&
 I_MORTAL_JIT_DEVICE_APPROVAL==3&&I_MORTAL_JIT_ACCOUNT_AUTHENTICATION==4&&
 I_MORTAL_JIT_DEVICE_LINKING==5&&I_MORTAL_JIT_RECOVERY==6&&
 I_MORTAL_JIT_SHARED_CUSTODY==7&&I_MORTAL_JIT_ROOT_AUTHORITY==8&&
 I_MORTAL_JIT_RELEASE_APPROVAL==9&&I_MORTAL_JIT_CHECKPOINT==10&&
 I_MORTAL_JIT_TRANSPORT_IDENTITY==11,"I_Mortal role protocol changed");
static unsigned checks;
static int zero(const void *data,size_t size){const unsigned char *p=data;for(size_t i=0;i<size;i++)if(p[i])return 0;return 1;}
static int deny(const unsigned char *wire,size_t length,uint64_t now){
 struct i_mortal_jit_request out;memset(&out,0xa5,sizeof(out));checks++;
 return i_mortal_jit_request_decode(wire,length,now,&out)==0&&zero(&out,sizeof(out));
}
int main(void){
 struct i_mortal_jit_request claim;unsigned char out[I_MORTAL_JIT_REQUEST_SIZE],bad[I_MORTAL_JIT_REQUEST_SIZE];
 for(unsigned i=0;i<11;i++){
  if(!i_mortal_jit_request_decode(public_vectors[i],392,1001,&claim)||claim.role!=i+1||claim.authority_epoch!=7||claim.issued_at!=1000||claim.expiry!=1060)return 1;
  if(!i_mortal_jit_request_encode(&claim,1001,out)||memcmp(out,public_vectors[i],392))return 2;
  checks+=2;
 }
 for(size_t n=0;n<392;n++)if(!deny(public_vectors[0],n,1001))return 3;
 if(!deny(public_vectors[0],393,1001)||!deny(NULL,392,1001))return 4;
 for(unsigned pos=12;pos<16;pos++)for(unsigned v=1;v<256;v++){
  memcpy(bad,public_vectors[0],392);bad[pos]=(unsigned char)v;if(!deny(bad,392,1001))return 5;
 }
 for(unsigned i=0;i<11;i++){
  memcpy(bad,public_vectors[0],392);memset(bad+40+i*32,0,32);if(!deny(bad,392,1001))return 6;
 }
 for(unsigned i=0;i<8;i++){
  memcpy(bad,public_vectors[0],392);bad[i]^=1;if(!deny(bad,392,1001))return 7;
 }
 if(!deny(public_vectors[0],392,999)||!deny(public_vectors[0],392,1060)||!deny(public_vectors[0],392,UINT64_MAX))return 8;
 if(!i_mortal_jit_request_decode(public_vectors[0],392,1001,&claim))return 9;
 for(unsigned i=0;i<5;i++){
  struct i_mortal_jit_request invalid=claim;
  if(i==0)invalid.role=0;else if(i==1)invalid.role=12;else if(i==2)invalid.authority_epoch=0;else if(i==3)invalid.expiry=1061;else invalid.authority_epoch=UINT64_MAX;
  memset(out,0xa5,sizeof(out));checks++;
  if(i_mortal_jit_request_encode(&invalid,1001,out)||!zero(out,sizeof(out)))return 10;
 }
 memset(out,0xa5,sizeof(out));checks++;
 if(i_mortal_jit_request_encode(NULL,1001,out)||!zero(out,sizeof(out)))return 11;
 if(!i_mortal_jit_request_same_scope(&claim,&claim,1001))return 12;
 checks++;
 for(unsigned i=0;i<11;i++)for(unsigned j=0;j<32;j++){
  struct i_mortal_jit_request other=claim;other.bindings[i][j]^=1;checks++;
  if(i_mortal_jit_request_same_scope(&claim,&other,1001))return 13;
 }
 for(unsigned i=0;i<4;i++){
  struct i_mortal_jit_request other=claim;checks++;
  if(i==0)other.role=I_MORTAL_JIT_AGENT_TRADE;else if(i==1)other.authority_epoch++;else if(i==2)other.issued_at++;else other.expiry--;
  if(i_mortal_jit_request_same_scope(&claim,&other,1001))return 14;
 }
 checks+=3;
 if(i_mortal_jit_request_same_scope(NULL,&claim,1001)||i_mortal_jit_request_same_scope(&claim,NULL,1001)||i_mortal_jit_request_same_scope(&claim,&claim,1060))return 15;
 printf("I_Mortal public JIT codec checks=%u\n",checks);return 0;
}
