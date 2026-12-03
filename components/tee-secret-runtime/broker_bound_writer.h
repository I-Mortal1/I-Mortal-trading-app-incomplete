#ifndef I_MORTAL_BROKER_BOUND_WRITER_H
#define I_MORTAL_BROKER_BOUND_WRITER_H
#include "broker_action_binding.h"

/* I_Mortal native-only PUBLIC request values. This struct is NOT a wire format:
 * never serialize native padding, pointers or this ABI to another component.
 * Service must independently authenticate caller/current policy, resolve the
 * exact public request, recompute bindings, order revocation/reservation durably
 * and return its exact monotonic expiry. Public digests are never authority.
 */
struct imortal_broker_reservation_request {
    struct imortal_receiver_message claim;
    struct imortal_broker_writer_pipe pipe;
    uint8_t policy_epoch[32],replay_key[32],scope[32];
    uint8_t frame[I_MORTAL_BROKER_FRAME_MAX];
    size_t frame_size;
};
/* Passed BY VALUE: service receives no pointer into the writer's saved request.
 * This is a future independently enrolled native service port, NOT an app/model
 * callback, unsigned approval flag or a default/local accepting implementation.
 * Native context must not expose private material, policy or transport handles
 * to any harness. No implementation or authenticated transport is supplied here.
 */
typedef int (*imortal_broker_bound_reserve)(struct imortal_broker_reservation_request,
                                           struct timespec *,void *);
/* Inactive source composition only. Dedicated guarded single-thread owner;
 * factory alone supplies immutable expected claim/pipe/epoch and compiled port.
 * Expose neither this nor bare writer/helper APIs through model/app/browser/FFI.
 * Copies bounded public inputs, computes exact binding, then uses the existing
 * one-attempt writer with a private binding-checking adapter. No proof adoption
 * nonce reuse, alternate port, retry/refund or legacy FD12 protocol fallback.
 * Any denial/uncertainty requires whole-channel/child retirement/reconciliation.
 * Return 1 means kernel delivery only, NOT service execution or signing.
 * External watchdog and actual independent service/factory/TEE acceptance remain
 * mandatory. All five native/device/browser acceptance remains pending.
 */
int imortal_broker_bound_write(const struct imortal_receiver_message *,
    const struct imortal_broker_writer_pipe *,const uint8_t [32],const uint8_t *,size_t,
    imortal_broker_bound_reserve,void *);
#endif
