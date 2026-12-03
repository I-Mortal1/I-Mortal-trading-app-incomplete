#include "staged_replay_client_v1.h"
#include <string.h>
struct ports {struct imortal_staged_replay_client_attempt_v1 replay;struct imortal_staged_replay_client_pin_v1 pin;imortal_staged_decision_clock_v1 clock;imortal_staged_decision_current_v1 current;void *context;};
static int clock_port(uint64_t *out,void *v){struct ports *p=v;return p->clock(out,p->context);}
static int current_port(struct imortal_staged_decision_profile_v1 profile,const uint8_t digest[32],void *v){struct ports *p=v;return p->current(profile,digest,p->context);}
static int burn_port(const uint8_t key[32],const uint8_t digest[32],uint64_t expires,void *v){struct ports *p=v;return imortal_staged_replay_client_v1_burn(&p->replay,&p->pin,key,digest,expires);}
int imortal_staged_replay_decision_v1_verify_once(struct imortal_staged_replay_decision_attempt_v1 *state,const struct imortal_staged_decision_profile_v1 *profile,const struct imortal_staged_admission_claim_v1 *claim,const uint8_t *receipt,size_t size,const struct imortal_staged_replay_client_pin_v1 *pin,imortal_staged_decision_clock_v1 clock,imortal_staged_decision_current_v1 current,void *context){
 if(!state||atomic_exchange(&state->used,1)!=0)return 0;
 if(!profile||!claim||!receipt||size!=160||!pin||!clock||!current)return 0;
 const struct imortal_staged_decision_profile_v1 p=*profile;const struct imortal_staged_admission_claim_v1 c=*claim;uint8_t r[160];memcpy(r,receipt,160);
 struct ports ports={.replay={0},.pin=*pin,.clock=clock,.current=current,.context=context};struct imortal_staged_decision_attempt_v1 attempt={0};
 return imortal_staged_decision_v1_verify_once(&attempt,&p,&c,r,160,clock_port,current_port,burn_port,&ports);
}
