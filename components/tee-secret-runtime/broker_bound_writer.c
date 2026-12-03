#include "broker_bound_writer.h"
#include "runtime_guard.h"
#include <openssl/crypto.h>
#include <stdatomic.h>
#include <string.h>

_Static_assert(ATOMIC_INT_LOCK_FREE==2,"I_Mortal lock-free attempt guard required");
static atomic_uint attempted;
struct binding_context {
    struct imortal_broker_reservation_request request;
    imortal_broker_bound_reserve port;
    void *service_context;
};
static int reserve_bound(struct imortal_receiver_message claim,
    struct imortal_broker_writer_pipe pipe,struct timespec *deadline,void *opaque){
    struct binding_context *context=opaque;
    uint8_t replay_key[32],scope[32];
    if(!deadline||imortal_runtime_guard_check()||imortal_runtime_guard_owner()||
       !imortal_broker_action_binding(&claim,&pipe,context->request.policy_epoch,replay_key,scope)||
       CRYPTO_memcmp(replay_key,context->request.replay_key,32)||
       CRYPTO_memcmp(scope,context->request.scope,32)||
       !imortal_broker_claimed_request_frame_check(context->request.frame,
            context->request.frame_size,&context->request.claim))return 0;
    /* No saved request pointer escapes. Result must come from the factory's
     * actual independently authenticated durable service, never local success. */
    return context->port(context->request,deadline,context->service_context)==1;
}
int imortal_broker_bound_write(const struct imortal_receiver_message *input,
    const struct imortal_broker_writer_pipe *input_pipe,const uint8_t input_epoch[32],
    const uint8_t *frame,size_t size,imortal_broker_bound_reserve port,void *service_context){
    if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)!=0)return 0;
    if(!input||!input_pipe||!input_epoch||!frame||!port||
       size<=I_MORTAL_BROKER_FRAME_HEADER||size>I_MORTAL_BROKER_FRAME_MAX||
       imortal_runtime_guard_check()||imortal_runtime_guard_owner())return 0;
    struct binding_context context={0};
    context.request.claim=*input;context.request.pipe=*input_pipe;
    context.request.frame_size=size;memcpy(context.request.frame,frame,size);
    memcpy(context.request.policy_epoch,input_epoch,32);
    context.port=port;context.service_context=service_context;
    if(!imortal_broker_claimed_request_frame_check(context.request.frame,size,&context.request.claim)||
       !imortal_broker_action_binding(&context.request.claim,&context.request.pipe,
            context.request.policy_epoch,context.request.replay_key,context.request.scope))return 0;
    return imortal_broker_atomic_write(&context.request.claim,&context.request.pipe,
        context.request.frame,size,reserve_bound,&context);
}
