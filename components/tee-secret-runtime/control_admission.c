#include "control_admission.h"
#include "control_exec.h"
#include <limits.h>
#include <openssl/sha.h>
#include <string.h>
static int nonzero(const uint8_t p[32]){unsigned v=0;for(unsigned i=0;i<32;i++)v|=p[i];return v!=0;}
static void put(uint8_t *p,uint64_t v,unsigned n){for(unsigned i=0;i<n;i++)p[n-1-i]=(uint8_t)(v>>(8*i));}
static uint64_t number(const uint8_t *p,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v=v<<8|p[i];return v;}
int imortal_control_admission_encode(const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,uint8_t out[448]){
 if(!out)return 0;
 memset(out,0,448);
 if(!a||!p||a->root.role!=IMORTAL_ROOT_NATIVE_CONTROL||!a->root.uid||!a->root.gid||!a->actor_pid||a->actor_pid>INT_MAX||!a->creator_pid||a->creator_pid>INT_MAX||a->actor_pid==a->creator_pid||!a->creator_uid||!a->root.root_device||!a->root.root_inode||!a->process_start_ticks||a->process_start_ticks>INT64_MAX||!a->epoch||a->epoch>=((uint64_t)1<<63)||a->startup_ms<250||a->total_ms>15000||a->startup_ms>a->total_ms||a->actor_pid!=p->actor_pid||a->root.uid!=p->actor_uid||a->creator_pid!=p->creator_pid||a->creator_uid!=p->creator_uid||a->epoch!=p->epoch||memcmp(a->channel_binding,p->channel_binding_sha256,32))return 0;
 const uint8_t *digests[]={a->boot_id,a->image_manifest,a->native_elf,a->configuration,a->policy_binding,a->compiled_ports,a->channel_binding,a->authority_policy,a->claim,a->guardian};
 for(unsigned i=0;i<10;i++)if(!nonzero(digests[i]))return 0;
 for(unsigned i=0;i<6;i++)if(!a->root.namespace_inode[i])return 0;
 memcpy(out,"IMHD0001",8);put(out+8,a->root.role,4);put(out+12,a->root.uid,4);put(out+16,a->root.gid,4);put(out+20,a->actor_pid,4);put(out+24,a->creator_pid,4);put(out+28,a->creator_uid,4);put(out+32,a->root.root_device,8);put(out+40,a->root.root_inode,8);
 for(unsigned i=0;i<6;i++)put(out+48+i*8,a->root.namespace_inode[i],8);
 put(out+96,a->process_start_ticks,8);for(unsigned i=0;i<10;i++)memcpy(out+104+i*32,digests[i],32);put(out+424,a->epoch,8);put(out+432,a->total_ms,4);put(out+436,a->startup_ms,4);return 1;
}
int imortal_control_admission_decode(const uint8_t *wire,size_t size,const struct imortal_control_approval_profile *p,struct imortal_control_admission *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));if(!wire||size!=448||!p||memcmp(wire,"IMHD0001",8))return 0;
 for(unsigned i=440;i<448;i++)if(wire[i])return 0;
 struct imortal_control_admission a={0};a.root.role=(unsigned)number(wire+8,4);a.root.uid=(unsigned)number(wire+12,4);a.root.gid=(unsigned)number(wire+16,4);a.actor_pid=(uint32_t)number(wire+20,4);a.creator_pid=(uint32_t)number(wire+24,4);a.creator_uid=(uint32_t)number(wire+28,4);a.root.root_device=number(wire+32,8);a.root.root_inode=number(wire+40,8);
 for(unsigned i=0;i<6;i++)a.root.namespace_inode[i]=number(wire+48+i*8,8);
 a.process_start_ticks=number(wire+96,8);uint8_t *digests[]={a.boot_id,a.image_manifest,a.native_elf,a.configuration,a.policy_binding,a.compiled_ports,a.channel_binding,a.authority_policy,a.claim,a.guardian};for(unsigned i=0;i<10;i++)memcpy(digests[i],wire+104+i*32,32);
 a.epoch=number(wire+424,8);a.total_ms=(uint32_t)number(wire+432,4);a.startup_ms=(uint32_t)number(wire+436,4);uint8_t encoded[448];if(!imortal_control_admission_encode(&a,p,encoded)||memcmp(encoded,wire,448))return 0;
 *out=a;return 1;
}
int imortal_control_admission_digest(const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,uint8_t out[32]){
 if(!out)return 0;
 memset(out,0,32);static const char domain[]="I-MORTAL:NATIVE-CONTROL-ADMISSION:V1";uint8_t bytes[sizeof(domain)+448];memcpy(bytes,domain,sizeof(domain));if(!imortal_control_admission_encode(a,p,bytes+sizeof(domain)))return 0;
 uint8_t digest[32];if(!SHA256(bytes,sizeof(bytes),digest))return 0;
 memcpy(out,digest,32);return 1;
}
int imortal_control_admission_request(const struct imortal_control_admission *a,const struct imortal_control_approval_profile *p,unsigned op,const uint8_t nonce[32],uint8_t out[132]){
 if(!out)return 0;
 memset(out,0,132);uint8_t digest[32];return imortal_control_admission_digest(a,p,digest)&&imortal_control_approval_request(p,op,digest,nonce,out);
}
