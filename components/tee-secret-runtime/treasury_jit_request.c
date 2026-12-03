#include "treasury_jit_request.h"
#include <string.h>
/* Public buffers must be disjoint. Reject wrapping ranges and overlap before
 * copying/clearing storage; null input retains the existing zero-output denial. */
static int disjoint(const void *a,size_t an,const void *b,size_t bn){
 uintptr_t av=(uintptr_t)a,bv=(uintptr_t)b;
 if(!a||!b||!an||!bn||an>UINTPTR_MAX-av||bn>UINTPTR_MAX-bv)return 0;
 return av+an<=bv||bv+bn<=av;
}
static void put(unsigned char *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-i-1]=(unsigned char)(v>>(8*i));}
static uint64_t get(const unsigned char *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|p[i];return v;}
static int valid(const struct i_mortal_jit_request *p,uint64_t now){
 if(p->role<I_MORTAL_JIT_MANUAL_WALLET||p->role>I_MORTAL_JIT_TRANSPORT_IDENTITY||!p->authority_epoch||p->authority_epoch>INT64_MAX||
    p->issued_at>INT64_MAX||p->expiry>INT64_MAX||now>INT64_MAX||
    p->expiry<=p->issued_at||p->expiry-p->issued_at>60||now<p->issued_at||now>=p->expiry)return 0;
 for(unsigned i=0;i<I_MORTAL_JIT_REQUEST_BINDINGS;i++){
  unsigned char any=0;for(unsigned j=0;j<32;j++)any|=p->bindings[i][j];if(!any)return 0;
 }return 1;
}
int i_mortal_jit_request_encode(const struct i_mortal_jit_request *input,uint64_t now,unsigned char out[I_MORTAL_JIT_REQUEST_SIZE]){
 if(!out)return 0;
 if(input&&!disjoint(input,sizeof(*input),out,I_MORTAL_JIT_REQUEST_SIZE))return 0;
 struct i_mortal_jit_request p={0};if(input)p=*input;
 memset(out,0,I_MORTAL_JIT_REQUEST_SIZE);
 if(!input||!valid(&p,now))return 0;
 memcpy(out,"IMJIT001",8);put(out+8,p.role,4);
 put(out+16,p.authority_epoch,8);put(out+24,p.issued_at,8);put(out+32,p.expiry,8);
 memcpy(out+40,p.bindings,sizeof(p.bindings));return 1;
}
int i_mortal_jit_request_decode(const unsigned char *wire,size_t length,uint64_t now,struct i_mortal_jit_request *out){
 if(!out)return 0;
 if(wire&&length&&!disjoint(wire,length,out,sizeof(*out)))return 0;
 unsigned char snapshot[I_MORTAL_JIT_REQUEST_SIZE];
 if(wire&&length==sizeof(snapshot))memcpy(snapshot,wire,sizeof(snapshot));
 memset(out,0,sizeof(*out));
 if(!wire||length!=sizeof(snapshot)||memcmp(snapshot,"IMJIT001",8))return 0;
 for(unsigned i=12;i<16;i++)if(snapshot[i])return 0;
 struct i_mortal_jit_request p={0};p.role=(uint32_t)get(snapshot+8,4);
 p.authority_epoch=get(snapshot+16,8);p.issued_at=get(snapshot+24,8);p.expiry=get(snapshot+32,8);
 memcpy(p.bindings,snapshot+40,sizeof(p.bindings));
 if(!valid(&p,now))return 0;
 *out=p;return 1;
}
int i_mortal_jit_request_same_scope(const struct i_mortal_jit_request *request,const struct i_mortal_jit_request *expected,uint64_t now){
 unsigned char actual_wire[I_MORTAL_JIT_REQUEST_SIZE],expected_wire[I_MORTAL_JIT_REQUEST_SIZE];
 if(!i_mortal_jit_request_encode(request,now,actual_wire)||!i_mortal_jit_request_encode(expected,now,expected_wire))return 0;
 return memcmp(actual_wire,expected_wire,sizeof(actual_wire))==0;
}
