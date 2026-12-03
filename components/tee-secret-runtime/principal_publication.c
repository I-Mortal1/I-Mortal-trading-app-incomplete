#include "principal_publication.h"
#include "runtime_guard.h"
#include <openssl/sha.h>
#include <string.h>
struct ports {
 imortal_registry_clock clock;imortal_registry_admission admission;
 imortal_receiver_principal_current current;void *context;uint64_t last;unsigned observed;
};
static int clock_port(uint64_t *out,void *opaque){
 struct ports *p=opaque;uint64_t now=0;
 if(p->clock(&now,p->context)!=1||(p->observed&&now<p->last))return 0;
 p->observed=1;p->last=now;*out=now;return 1;
}
static int admission_port(struct imortal_registry_profile profile,void *opaque){struct ports *p=opaque;return p->admission(profile,p->context);}
static int current_port(struct imortal_receiver_result_claim claim,const uint8_t digest[32],void *opaque){struct ports *p=opaque;return p->current(claim,digest,p->context);}
static uint64_t number(const uint8_t *p){uint64_t n=0;for(unsigned i=0;i<8;i++)n=(n<<8)|p[i];return n;}
int imortal_principal_publication(struct imortal_principal_publication_attempt *attempt,
 const struct imortal_receiver_result_claim *input,const struct imortal_registry_profile *profile,
 const uint8_t *response,size_t size,imortal_registry_clock clock,imortal_registry_admission admission,
 imortal_receiver_principal_current current,void *context,uint8_t out[1336]){
 if(!out)return 0;
 memset(out,0,1336);
 if(!attempt||attempt->used)return 0;
 attempt->used=1;
 if(!input||!profile||!response||size!=1304||!clock||!admission||!current||imortal_runtime_guard_check())return 0;
 const struct imortal_receiver_result_claim claim=*input;const struct imortal_registry_profile trusted=*profile;
 uint8_t copy[1304],encoded[352],packet[1336],digest[32];memcpy(copy,response,sizeof(copy));
 struct ports ports={.clock=clock,.admission=admission,.current=current,.context=context};
 struct imortal_receiver_principal principal;struct imortal_registry_challenge challenge;
 if(memcmp(copy,"IMPR0001",8)||!imortal_receiver_principal_verify(&claim,&trusted,copy+8,1296,clock_port,admission_port,current_port,&ports,&principal)||
  !imortal_receiver_principal_claim(&claim,encoded)||!SHA256(encoded,sizeof(encoded),digest)||
  !imortal_receiver_principal_challenge(&claim,copy+8,1296,&challenge))return 0;
 memcpy(packet,"IMPB0001",8);memcpy(packet+8,digest,32);memcpy(packet+40,copy+8,1296);
 uint64_t now=0,expiry=number(copy+8+1112+112);
 if(current_port(claim,challenge.request_digest,&ports)!=1||clock_port(&now,&ports)!=1||now>=expiry||imortal_runtime_guard_check())return 0;
 memcpy(out,packet,1336);return 1;
}
