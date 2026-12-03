#define _GNU_SOURCE
#include "control_host_enrollment_provider.h"
#include "runtime_guard.h"
#include <stdatomic.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* I_Mortal UNSELECTED composition candidate, not independent enrollment.
 * No accepting provider or test adapter is linked here. No production caller
 * or approved release selection is supplied by defining this symbol. */
_Static_assert(ATOMIC_INT_LOCK_FREE==2,"I_Mortal lock-free attempt guard required");
static atomic_uint attempted;
static int nonzero(const uint8_t value[32]){
    unsigned seen=0;for(unsigned i=0;i<32;i++)seen|=value[i];return seen!=0;
}
static int fresh(const struct timespec *start,struct timespec *last,unsigned limit){
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now)||now.tv_sec<0||now.tv_nsec<0||
       now.tv_nsec>=1000000000L||now.tv_sec<last->tv_sec||
       (now.tv_sec==last->tv_sec&&now.tv_nsec<last->tv_nsec))return 0;
    time_t seconds=now.tv_sec-start->tv_sec;long nanos=now.tv_nsec-start->tv_nsec;
    if(nanos<0){seconds--;nanos+=1000000000L;}
    if(seconds<0||seconds>15||(uint64_t)seconds*1000+(unsigned long)nanos/1000000>=limit)return 0;
    *last=now;return 1;
}
int imortal_control_host_v2_enroll(struct imortal_control_host_v2_admission *out){
    if(atomic_exchange_explicit(&attempted,1,memory_order_relaxed)!=0)return 0;
    if(!out)return 0;
    memset(out,0,sizeof(*out));
    struct timespec start,last;
    if(clock_gettime(CLOCK_MONOTONIC,&start)||start.tv_sec<0||start.tv_nsec<0||
       start.tv_nsec>=1000000000L)return 0;
    last=start;
    const int descriptors[]={3,4,5,6,7,9,10};
    if(!getuid()||!getgid()||getuid()!=geteuid()||getgid()!=getegid()||
       syscall(SYS_gettid)!=getpid()||imortal_runtime_guard_owner()==0||
       imortal_runtime_guard_null_standard_streams()||
       imortal_runtime_guard_inherited_descriptors(descriptors,7))return 0;
    struct I_Mortal_control_enrollment_snapshot supplied={0};void *context=NULL;
    if(I_Mortal_control_enrollment_capture(&supplied,&context)!=1){
        /* A failed provider must transfer nothing. Defensively retire any
         * partial context without gating cleanup on currentness/freshness. */
        if(context){
            uint8_t policy[32];memcpy(policy,supplied.policy_binding,32);
            (void)I_Mortal_control_enrollment_retire(policy,context);
        }
        memset(out,0,sizeof(*out));return 0;
    }
    const struct I_Mortal_control_enrollment_snapshot snapshot=supplied;
    int valid=0;
    if(!context||snapshot.total_ms<250||snapshot.total_ms>15000||
       snapshot.root.role!=IMORTAL_ROOT_NATIVE_CONTROL||
       !nonzero(snapshot.configuration_sha256)||!nonzero(snapshot.policy_binding)||
       !fresh(&start,&last,snapshot.total_ms))goto deny;
    struct imortal_receiver_root_policy layout=snapshot.root;
    layout.role=IMORTAL_ROOT_PRINCIPAL; /* Existing role3 uses this fixed layout. */
    if(!imortal_receiver_root_policy_check(&layout)||!fresh(&start,&last,snapshot.total_ms))goto deny;
    uint8_t policy[32];memcpy(policy,snapshot.policy_binding,32);
    if(I_Mortal_control_enrollment_current(policy,context)!=1||
       memcmp(policy,snapshot.policy_binding,32)||!fresh(&start,&last,snapshot.total_ms))goto deny;
    const struct imortal_control_host_v2_admission admission={
        .root=snapshot.root,.total_ms=snapshot.total_ms,
        .startup={
            .configuration_current=I_Mortal_control_enrollment_configuration,.configuration_context=context,
            .lease={I_Mortal_control_enrollment_clock,I_Mortal_control_enrollment_message_current,
                I_Mortal_control_enrollment_registry_admitted,I_Mortal_control_enrollment_identity,
                I_Mortal_control_enrollment_adopt,I_Mortal_control_enrollment_adoption_current,context},
            .principal_clock=I_Mortal_control_enrollment_clock,
            .principal_admission=I_Mortal_control_enrollment_registry_admitted,
            .principal_current=I_Mortal_control_enrollment_principal_current,.principal_context=context,
            .publisher_current=I_Mortal_control_enrollment_publisher_current,.publisher_context=context},
        .current=I_Mortal_control_enrollment_current,.retire=I_Mortal_control_enrollment_retire,.context=context};
    *out=admission;memcpy(out->configuration_sha256,snapshot.configuration_sha256,32);
    memcpy(out->policy_binding,snapshot.policy_binding,32);valid=1;
deny:
    /* Ownership cleanup is never gated by currentness or freshness. On success
     * it transfers to the existing host, which retires exactly once. */
    if(!valid){
        uint8_t policy[32];memcpy(policy,snapshot.policy_binding,32);
        (void)I_Mortal_control_enrollment_retire(policy,context);
        memset(out,0,sizeof(*out));
    }
    return valid;
}
