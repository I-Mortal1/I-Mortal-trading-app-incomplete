#include "control_bootstrap_v2.h"
#include <limits.h>
#include <string.h>
static uint64_t number_v2(const uint8_t *p,unsigned n){uint64_t out=0;for(unsigned i=0;i<n;i++)out=(out<<8)|p[i];return out;}
static int zero_v2(const uint8_t *p,unsigned n){unsigned v=0;for(unsigned i=0;i<n;i++)v|=p[i];return v==0;}
int imortal_control_bootstrap_v2_decode(const uint8_t *data,size_t size,struct imortal_control_bootstrap_v2 *out){
 if(!out)return 0;
 memset(out,0,sizeof(*out));if(!data||size!=2528)return 0;
 uint8_t copy[2528],legacy[2416];memcpy(copy,data,sizeof(copy));if(memcmp(copy,"IMCF0002",8))return 0;
 memcpy(legacy,copy,sizeof(legacy));memcpy(legacy,"IMCF0001",8);
 struct imortal_control_bootstrap_v2 decoded={0};if(!imortal_control_bootstrap_decode(legacy,sizeof(legacy),&decoded.base))return 0;
 const uint8_t *p=copy+2416;struct imortal_control_authority_channel *a=&decoded.descriptors.authority;
 if(number_v2(p,4)!=2||number_v2(p+4,4)!=1||number_v2(p+8,4)<250||number_v2(p+8,4)>5000||!zero_v2(p+72,40)||zero_v2(p+40,32))return 0;
 for(unsigned i=12;i<=20;i+=4)if(!number_v2(p+i,4)||number_v2(p+i,4)>INT_MAX)return 0;
 a->version=2;a->role=1;a->timeout_ms=(unsigned)number_v2(p+8,4);a->creator_pid=(unsigned)number_v2(p+12,4);a->creator_uid=(unsigned)number_v2(p+16,4);a->creator_gid=(unsigned)number_v2(p+20,4);a->device=number_v2(p+24,8);a->inode=number_v2(p+32,8);memcpy(a->scope_binding,p+40,32);
 if(!a->device||!a->inode)return 0;
 for(unsigned i=0;i<5;i++)if(a->device==decoded.base.channels[i].device&&a->inode==decoded.base.channels[i].inode)return 0;
 decoded.descriptors.version=2;for(unsigned i=0;i<4;i++)decoded.descriptors.existing[i]=decoded.base.channels[i];
 decoded.descriptors.services[0]=decoded.base.service_kinds[0];decoded.descriptors.services[1]=decoded.base.service_kinds[1];
 *out=decoded;return 1;
}
