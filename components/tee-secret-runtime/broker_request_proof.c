#define _GNU_SOURCE
#include "broker_request_proof.h"
#include "runtime_guard.h"
#include <stdatomic.h>
#include <string.h>
#include <time.h>

_Static_assert(ATOMIC_INT_LOCK_FREE==2,"I_Mortal lock-free attempt guard required");
static atomic_uint attempted;
static int budget(const struct timespec *started,struct timespec *last){
    struct timespec now;
    if(imortal_runtime_guard_check()||imortal_runtime_guard_owner()||
       clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<0||now.tv_nsec<0||now.tv_nsec>=1000000000L||
       now.tv_sec<last->tv_sec||(now.tv_sec==last->tv_sec&&now.tv_nsec<last->tv_nsec))return 0;
    time_t seconds=now.tv_sec-started->tv_sec;
    if(seconds>15||(seconds==15&&now.tv_nsec>=started->tv_nsec))return 0;
    *last=now;return 1;
}
struct composition {
    struct imortal_receiver_lease_ports ports;
    struct imortal_receiver_result_claim claim;
    struct timespec started,last;
    unsigned observed;uint64_t last_authority;
};
static int clock_port(uint64_t *out,void *context){
    struct composition *p=context;uint64_t now=0;
    if(!out||!budget(&p->started,&p->last)||p->ports.clock(&now,p->ports.context)!=1||
       !budget(&p->started,&p->last)||now>INT64_MAX||now<p->claim.started_at||
       now<p->claim.message.started_at||now-p->claim.started_at>=15||
       now-p->claim.message.started_at>=15||(p->observed&&now<p->last_authority))return 0;
    p->observed=1;p->last_authority=now;*out=now;return 1;
}
static int current_port(struct imortal_provider_authority authority,struct imortal_receiver_message message,void *context){
    struct composition *p=context;
    return budget(&p->started,&p->last)&&p->ports.current(authority,message,p->ports.context)==1&&budget(&p->started,&p->last);
}
static int admitted_port(struct imortal_registry_profile profile,void *context){
    struct composition *p=context;
    return budget(&p->started,&p->last)&&p->ports.admitted(profile,p->ports.context)==1&&budget(&p->started,&p->last);
}
static int identity_port(struct imortal_receiver_result_claim claim,void *context){
    struct composition *p=context;
    return budget(&p->started,&p->last)&&p->ports.identity(claim,p->ports.context)==1&&budget(&p->started,&p->last);
}
static int adopt_port(struct imortal_receiver_result_claim claim,struct imortal_registry_challenge challenge,uint64_t expires,void *context){
    struct composition *p=context;
    return budget(&p->started,&p->last)&&p->ports.adopt(claim,challenge,expires,p->ports.context)==1&&budget(&p->started,&p->last);
}
static uint64_t expiry(const uint8_t proof[IMORTAL_RECEIVER_RESULT_SIZE]){
    /* Existing verified IMRS0001: ACK starts336, its expires_at starts112. */
    uint64_t value=0;for(unsigned i=0;i<8;i++)value=(value<<8)|proof[448+i];
    return value;
}

int imortal_broker_request_proof_verify(struct imortal_broker_request_proof_attempt *attempt,
    const struct imortal_receiver_result_claim *input,const struct imortal_provider_authority input_authorities[2],
    const struct imortal_registry_profile *input_root,const uint8_t *frame,size_t frame_size,
    const uint8_t *proof,size_t proof_size,const struct imortal_receiver_lease_ports *input_ports){
    if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)!=0)return 0;
    if(!attempt||attempt->used)return 0;
    attempt->used=1;attempt->verified=0;
    if(attempt->result.used||attempt->result.verified||!input||!input_authorities||!input_root||!input_ports||
       !frame||frame_size<=I_MORTAL_BROKER_FRAME_HEADER||frame_size>I_MORTAL_BROKER_FRAME_MAX||
       !proof||proof_size!=IMORTAL_RECEIVER_RESULT_SIZE)return 0;
    struct timespec started,last;
    if(clock_gettime(CLOCK_MONOTONIC,&started)||started.tv_sec<0||started.tv_nsec<0||started.tv_nsec>=1000000000L)return 0;
    last=started;
    const struct imortal_receiver_result_claim claim=*input;
    const struct imortal_provider_authority authorities[2]={input_authorities[0],input_authorities[1]};
    const struct imortal_registry_profile root=*input_root;
    const struct imortal_receiver_lease_ports ports=*input_ports;
    if(!ports.clock||!ports.current||!ports.admitted||!ports.identity||!ports.adopt||!ports.adoption_current||!budget(&started,&last))return 0;
    struct composition composed={.ports=ports,.claim=claim,.started=started,.last=last};
    uint8_t request[I_MORTAL_BROKER_FRAME_MAX],packet[IMORTAL_RECEIVER_RESULT_SIZE];
    memcpy(request,frame,frame_size);memcpy(packet,proof,proof_size);
    if(!imortal_broker_claimed_request_frame_check(request,frame_size,&claim.message)||!budget(&composed.started,&composed.last))return 0;
    if(!imortal_receiver_result_verify(&attempt->result,&claim,authorities,&root,packet,sizeof(packet),
       clock_port,current_port,admitted_port,identity_port,adopt_port,&composed)||!budget(&composed.started,&composed.last))return 0;
    /* Verification may already have adopted the nonce. Nothing below refunds it. */
    struct imortal_registry_challenge challenge;
    if(!imortal_receiver_result_challenge(&claim,authorities,packet+72,264,&challenge)||!budget(&composed.started,&composed.last))return 0;
    uint64_t expires=expiry(packet);
    if(!expires||ports.adoption_current(claim,challenge,expires,ports.context)!=1||!budget(&composed.started,&composed.last))return 0;
    /* Current adoption is not current key/role admission. Recheck every original
     * authority after that call; a late revocation cannot inherit cached proof. */
    if(!admitted_port(root,&composed)||
       !current_port(authorities[0],claim.message,&composed)||
       !current_port(authorities[1],claim.message,&composed))return 0;
    if(!identity_port(claim,&composed))return 0;
    uint64_t now=0;
    if(!clock_port(&now,&composed)||now>=expires)return 0;
    if(!imortal_broker_claimed_request_frame_check(request,frame_size,&claim.message)||!budget(&composed.started,&composed.last))return 0;
    attempt->verified=1;return 1;
}
