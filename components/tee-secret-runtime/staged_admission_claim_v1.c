#include "staged_admission_claim_v1.h"
#include <limits.h>
#include <openssl/sha.h>
#include <string.h>
static int overlap(const void *a,size_t an,const void *b,size_t bn){uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;if(an>UINTPTR_MAX-x||bn>UINTPTR_MAX-y)return 1;return an&&bn&&x<y+bn&&y<x+an;}
static int nonzero(const uint8_t p[32]){unsigned n=0;for(unsigned i=0;i<32;i++)n|=p[i];return n!=0;}
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(v>>(8*i));}
static uint64_t get(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=v<<8|p[i];return v;}
static int valid(const struct imortal_staged_admission_claim_v1 *p){
 if(!p->epoch||p->epoch>INT64_MAX||!p->started_at||p->started_at>INT64_MAX-15||p->expires_at<=p->started_at||p->expires_at>p->started_at+15||!p->supervisor_pid||p->supervisor_pid>INT_MAX||!p->supervisor_uid||!p->supervisor_gid)return 0;
 const uint8_t *digests[]={p->nonce,p->boot_id_digest,p->image_manifest,p->supervisor_elf,p->policy,p->guardian};for(unsigned i=0;i<6;i++)if(!nonzero(digests[i]))return 0;
 const struct imortal_control_authority_channel *a=&p->authority;
 if(a->version!=2||a->role!=1||a->timeout_ms<250||a->timeout_ms>5000||a->timeout_ms>(p->expires_at-p->started_at)*1000||!a->creator_pid||a->creator_pid>INT_MAX||a->creator_pid==p->supervisor_pid||!a->creator_uid||!a->creator_gid||!a->device||!a->inode||!nonzero(a->scope_binding))return 0;
 for(unsigned i=0;i<3;i++){
  const struct imortal_receiver_sealed_plan_v2 *plan=p->plans+i;
  if(!p->child_pid[i]||p->child_pid[i]>INT_MAX||p->child_pid[i]==p->supervisor_pid||p->child_pid[i]==a->creator_pid||!p->process_start_ticks[i]||p->process_start_ticks[i]>INT64_MAX||plan->root.role!=i+1||plan->root.uid!=p->supervisor_uid||plan->root.gid!=p->supervisor_gid||!plan->root.root_device||!plan->root.root_inode||!nonzero(p->scopes[i]))return 0;
  for(unsigned n=0;n<6;n++)if(!plan->root.namespace_inode[n])return 0;
  if(plan->root.namespace_inode[2]!=p->plans[0].root.namespace_inode[2])return 0;
  for(unsigned j=0;j<i;j++)if(p->child_pid[i]==p->child_pid[j]||!memcmp(p->scopes[i],p->scopes[j],32))return 0;
  for(unsigned k=0;k<2;k++){const uint8_t *h=k?plan->bootstrap_sha256:plan->executable_sha256;if(!nonzero(h))return 0;for(unsigned j=0;j<i*2+k;j++)if(!memcmp(h,j%2?p->plans[j/2].bootstrap_sha256:p->plans[j/2].executable_sha256,32))return 0;}
 }
 return 1;
}
int imortal_staged_admission_claim_v1_encode(const struct imortal_staged_admission_claim_v1 *input,uint8_t out[864]){
 if(!out||overlap(input,input?sizeof(*input):0,out,864))return 0;
 memset(out,0,864);if(!input)return 0;const struct imortal_staged_admission_claim_v1 p=*input;if(!valid(&p))return 0;
 uint8_t wire[864]={0};memcpy(wire,"IMSA0001",8);put(wire+8,p.epoch,8);put(wire+16,p.started_at,8);put(wire+24,p.expires_at,8);memcpy(wire+32,p.nonce,32);memcpy(wire+64,p.boot_id_digest,32);memcpy(wire+96,p.image_manifest,32);
 for(unsigned i=0;i<3;i++){uint8_t *r=wire+128+i*184;const struct imortal_receiver_sealed_plan_v2 *plan=p.plans+i;put(r,p.child_pid[i],4);put(r+4,plan->root.uid,4);put(r+8,plan->root.gid,4);put(r+12,plan->root.role,4);put(r+16,p.process_start_ticks[i],8);put(r+24,plan->root.root_device,8);put(r+32,plan->root.root_inode,8);for(unsigned n=0;n<6;n++)put(r+40+n*8,plan->root.namespace_inode[n],8);memcpy(r+88,plan->executable_sha256,32);memcpy(r+120,plan->bootstrap_sha256,32);memcpy(r+152,p.scopes[i],32);}
 const struct imortal_control_authority_channel *a=&p.authority;put(wire+680,a->version,4);put(wire+684,a->role,4);put(wire+688,a->timeout_ms,4);put(wire+692,a->creator_pid,4);put(wire+696,a->creator_uid,4);put(wire+700,a->creator_gid,4);put(wire+704,a->device,8);put(wire+712,a->inode,8);memcpy(wire+720,a->scope_binding,32);memcpy(wire+752,p.supervisor_elf,32);memcpy(wire+784,p.policy,32);memcpy(wire+816,p.guardian,32);put(wire+848,p.supervisor_pid,4);put(wire+852,p.supervisor_uid,4);put(wire+856,p.supervisor_gid,4);memcpy(out,wire,864);return 1;
}
int imortal_staged_admission_claim_v1_decode(const uint8_t *wire,size_t size,struct imortal_staged_admission_claim_v1 *out){
 if(!out||overlap(wire,wire?size:0,out,sizeof(*out)))return 0;
 memset(out,0,sizeof(*out));if(!wire||size!=864||memcmp(wire,"IMSA0001",8))return 0;for(unsigned i=860;i<864;i++)if(wire[i])return 0;
 struct imortal_staged_admission_claim_v1 p={0};p.epoch=get(wire+8,8);p.started_at=get(wire+16,8);p.expires_at=get(wire+24,8);memcpy(p.nonce,wire+32,32);memcpy(p.boot_id_digest,wire+64,32);memcpy(p.image_manifest,wire+96,32);
 for(unsigned i=0;i<3;i++){const uint8_t *r=wire+128+i*184;struct imortal_receiver_sealed_plan_v2 *plan=p.plans+i;p.child_pid[i]=(uint32_t)get(r,4);plan->root.uid=(unsigned)get(r+4,4);plan->root.gid=(unsigned)get(r+8,4);plan->root.role=(unsigned)get(r+12,4);p.process_start_ticks[i]=get(r+16,8);plan->root.root_device=get(r+24,8);plan->root.root_inode=get(r+32,8);for(unsigned n=0;n<6;n++)plan->root.namespace_inode[n]=get(r+40+n*8,8);memcpy(plan->executable_sha256,r+88,32);memcpy(plan->bootstrap_sha256,r+120,32);memcpy(p.scopes[i],r+152,32);}
 struct imortal_control_authority_channel *a=&p.authority;a->version=(unsigned)get(wire+680,4);a->role=(unsigned)get(wire+684,4);a->timeout_ms=(unsigned)get(wire+688,4);a->creator_pid=(unsigned)get(wire+692,4);a->creator_uid=(unsigned)get(wire+696,4);a->creator_gid=(unsigned)get(wire+700,4);a->device=get(wire+704,8);a->inode=get(wire+712,8);memcpy(a->scope_binding,wire+720,32);memcpy(p.supervisor_elf,wire+752,32);memcpy(p.policy,wire+784,32);memcpy(p.guardian,wire+816,32);p.supervisor_pid=(uint32_t)get(wire+848,4);p.supervisor_uid=(uint32_t)get(wire+852,4);p.supervisor_gid=(uint32_t)get(wire+856,4);uint8_t canonical[864];if(!imortal_staged_admission_claim_v1_encode(&p,canonical)||memcmp(wire,canonical,864))return 0;*out=p;return 1;
}
int imortal_staged_admission_claim_v1_digest(const struct imortal_staged_admission_claim_v1 *input,uint8_t out[32]){
 if(!out||overlap(input,input?sizeof(*input):0,out,32))return 0;
 memset(out,0,32);static const char domain[]="I_MORTAL:STAGED-RECEIVER-ADMISSION:V1";uint8_t bytes[sizeof(domain)+864],hash[32];memcpy(bytes,domain,sizeof(domain));if(!imortal_staged_admission_claim_v1_encode(input,bytes+sizeof(domain))||!SHA256(bytes,sizeof(bytes),hash))return 0;memcpy(out,hash,32);return 1;
}
