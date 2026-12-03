#ifndef IMORTAL_RECEIVER_LEASE_V2_H
#define IMORTAL_RECEIVER_LEASE_V2_H
#include "receiver_lease.h"
#include "receiver_result_ipc_v2.h"
/* Native-only random capability, not a key. NEVER serialize, display, log or
 * expose it to model/app/browser/FFI. No private-key or signing API exists here.
 * Public verification profiles and typed independent service ports only.
 * The dedicated native host owns this capability until process termination. */
struct imortal_receiver_lease_v2_handle {uint8_t opaque[32];};
/* Guarded single-threaded, dedicated native verifier only. One attempt/channel
 * per process: no reset/reissue even after failure or destruction. Snapshots
 * independently enrolled native context and mandatory live service ports.
 * Requires actual V2 process and metadata-only filesystem guards.
 * Returns a PENDING operation handle, never authority. Uses exact fixed FD3/4/5/6/10
 * result IPC. Random generation has no deterministic/weak fallback.
 */
int imortal_receiver_lease_v2_start(struct imortal_receiver_lease_v2_handle *,
 const struct imortal_control_descriptor_v2 *,const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 const struct imortal_receiver_lease_ports *);
/* -1 terminal deny, 0 pending, 1 full IPC proof/adoption verified and current.
 * No raw proof/keys/claims exposed, no caller-supplied verified flag accepted.
 * Supervisor MUST terminate blocked callbacks; caller must pace pending polls.
 */
int imortal_receiver_lease_v2_step(const struct imortal_receiver_lease_v2_handle *);
/* Exact independently resolved request scope; any failure with a valid handle
 * retires it permanently. Rechecks guard, kernel channel, identity, both signing
 * authorities, result signer admission, durable adoption and time around calls.
 * Expiry cannot exceed original signatures/ACK. Does NOT authorize another
 * request, key release, signing, file/env access or any shell/process operation.
 */
int imortal_receiver_lease_v2_check(const struct imortal_receiver_lease_v2_handle *,
 const struct imortal_receiver_result_claim *,uint64_t *);
/* Local retirement only, never authoritative server logout/revocation. */
int imortal_receiver_lease_v2_release(const struct imortal_receiver_lease_v2_handle *);
int imortal_receiver_lease_v2_destroy(const struct imortal_receiver_lease_v2_handle *);

#endif
