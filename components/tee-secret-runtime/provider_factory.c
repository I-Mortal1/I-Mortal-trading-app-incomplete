#include "provider_factory.h"
#include "provider_request.h"
#include "runtime_guard.h"
static int inventory(const struct imortal_provider_channels *profile,int control,int store){
    int declared[4]={control,profile->channels[0].descriptor,profile->channels[1].descriptor,store};
    return !imortal_provider_channels_check(profile,control,store)&&
        !imortal_runtime_guard_null_standard_streams()&&
        !imortal_runtime_guard_inherited_descriptors(declared,store>=0?4:3);
}
int imortal_provider_factory_admit(struct imortal_provider_factory_state *state,const struct imortal_provider_channels *input,int control,int store,const struct imortal_provider_authority input_authorities[2],const struct imortal_provider_request input_requests[2],imortal_provider_clock clock,imortal_provider_current current,imortal_provider_consume consume,void *context){
    if(!state||state->used)return 0;
    state->used=1;
    if(state->operation.state||!input||!input_authorities||!input_requests||!clock||!current||!consume)return 0;
    const struct imortal_provider_channels profile=*input;
    const struct imortal_provider_authority authorities[2]={input_authorities[0],input_authorities[1]};
    const struct imortal_provider_request requests[2]={input_requests[0],input_requests[1]};
    if(!inventory(&profile,control,store)||imortal_runtime_guard_init())return 0;
    if(!imortal_provider_send_requests(&profile,control,store,authorities,requests))return 0;
    if(!imortal_provider_operation_run(&state->operation,&profile,control,store,authorities,requests,clock,current,consume,context))return 0;
    return !imortal_runtime_guard_check()&&inventory(&profile,control,store);
}
