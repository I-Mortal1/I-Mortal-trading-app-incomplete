#define _POSIX_C_SOURCE 200809L
#include "provider_operation.h"
#include "runtime_guard.h"
#include <string.h>
#include <time.h>
struct ports {
    imortal_provider_clock clock;imortal_provider_current current;imortal_provider_consume consume;void *context;
    uint64_t last,started;unsigned observed;struct timespec monotonic;
};
static int tracked_clock(uint64_t *value,void *context){
    struct ports *p=context;struct timespec now;
    if(p->clock(value,p->context)!=1||clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<p->monotonic.tv_sec||
       (now.tv_sec==p->monotonic.tv_sec&&now.tv_nsec<p->monotonic.tv_nsec))return 0;
    time_t seconds=now.tv_sec-p->monotonic.tv_sec;
    if(seconds>15||(seconds==15&&now.tv_nsec>=p->monotonic.tv_nsec)||*value<p->started||*value-p->started>=15||(p->observed&&*value<p->last))return 0;
    p->last=*value;p->observed=1;return 1;
}
static int current_port(struct imortal_provider_authority a,struct imortal_provider_request q,void *context){struct ports *p=context;return p->current(a,q,p->context);}
static int consume_port(struct imortal_provider_request a,struct imortal_provider_request b,uint64_t expires,void *context){struct ports *p=context;return p->consume(a,b,expires,p->context);}
static int bindings(const struct imortal_provider_channels *profile,int control,int store,const struct imortal_provider_request q[2]){
    struct imortal_provider_request expected[2];
    if(imortal_provider_bound_requests(profile,control,store,q[0].nonce,q[0].started_at,expected))return 0;
    for(unsigned i=0;i<2;i++)if(expected[i].role!=q[i].role||expected[i].started_at!=q[i].started_at||memcmp(expected[i].workload,q[i].workload,32)||memcmp(expected[i].role_binding,q[i].role_binding,32)||memcmp(expected[i].channel_digest,q[i].channel_digest,32)||memcmp(expected[i].nonce,q[i].nonce,32))return 0;
    return 1;
}
int imortal_provider_operation_run(struct imortal_provider_operation *operation,const struct imortal_provider_channels *input,int control,int store,const struct imortal_provider_authority input_authorities[2],const struct imortal_provider_request input_requests[2],imortal_provider_clock clock,imortal_provider_current current,imortal_provider_consume consume,void *context){
    if(!operation||operation->state)return 0;
    operation->state=1;
    if(!input||!input_authorities||!input_requests||!clock||!current||!consume||imortal_runtime_guard_check())return 0;
    const struct imortal_provider_channels profile=*input;
    const struct imortal_provider_authority authorities[2]={input_authorities[0],input_authorities[1]};
    const struct imortal_provider_request requests[2]={input_requests[0],input_requests[1]};
    struct ports ports={.clock=clock,.current=current,.consume=consume,.context=context,.started=requests[0].started_at};
    if(clock_gettime(CLOCK_MONOTONIC,&ports.monotonic)||!bindings(&profile,control,store,requests))return 0;
    struct imortal_provider_receipt receipts[2];uint64_t now;
    if(tracked_clock(&now,&ports)!=1)return 0;
    for(unsigned i=0;i<2;i++){
        if(!imortal_provider_receive_receipt(&profile,control,store,requests,i,&receipts[i])||tracked_clock(&now,&ports)!=1)return 0;
    }
    if(!imortal_provider_admission_verify(authorities,requests,receipts,tracked_clock,current_port,consume_port,&ports)||
       imortal_runtime_guard_check()||!bindings(&profile,control,store,requests)||tracked_clock(&now,&ports)!=1||
       now>=receipts[0].expires_at||now>=receipts[1].expires_at)return 0;
    operation->state=2;return 1;
}
