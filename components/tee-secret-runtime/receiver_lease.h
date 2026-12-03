#ifndef IMORTAL_RECEIVER_LEASE_H
#define IMORTAL_RECEIVER_LEASE_H
#include "receiver_result_ipc.h"
/* Native-only capability, NEVER serialize/log or hand to model/app/browser.
 * Future host bridge must hold it behind a native opaque object. Random bytes
 * identify this guarded process's private state; they are not signing keys.
 */
struct imortal_receiver_lease_handle {uint8_t opaque[32];};
/* Authoritative read of existing adoption/current revocation, NOT another
 * consume/adopt and NOT a cached local success flag. Must match the exact
 * verified commit challenge/digest, not merely account/nonce. Every use.
 */
typedef int (*imortal_receiver_adoption_current)(struct imortal_receiver_result_claim,
 struct imortal_registry_challenge,uint64_t,void *);
struct imortal_receiver_lease_ports {
 imortal_provider_clock clock;
 imortal_receiver_message_current current;
 imortal_registry_admission admitted;
 imortal_receiver_result_identity identity;
 imortal_receiver_result_adopt adopt;
 imortal_receiver_adoption_current adoption_current;
 void *context;
};
/* Guarded single-threaded, dedicated native verifier only. One attempt/channel
 * per process: no reset/reissue even after failure or destruction. Snapshots
 * independently enrolled native context and mandatory live service ports.
 * Returns a PENDING operation handle, never authority. Uses exact fixed FD3/4/5/6
 * result IPC. Random generation has no deterministic/weak fallback.
 */
int imortal_receiver_lease_start(struct imortal_receiver_lease_handle *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 const struct imortal_receiver_lease_ports *);
/* -1 terminal deny, 0 pending, 1 full IPC proof/adoption verified and current.
 * No raw proof/keys/claims exposed, no caller-supplied verified flag accepted.
 * Supervisor MUST terminate blocked callbacks; caller must pace pending polls.
 */
int imortal_receiver_lease_step(const struct imortal_receiver_lease_handle *);
/* Exact independently resolved request scope; any failure with a valid handle
 * retires it permanently. Rechecks guard, kernel channel, identity, both signing
 * authorities, result signer admission, durable adoption and time around calls.
 * Expiry cannot exceed original signatures/ACK. Does NOT authorize another
 * request, key release, signing, file/env access or any shell/process operation.
 */
int imortal_receiver_lease_check(const struct imortal_receiver_lease_handle *,
 const struct imortal_receiver_result_claim *,uint64_t *);
/* Local retirement only, never authoritative server logout/revocation. */
int imortal_receiver_lease_release(const struct imortal_receiver_lease_handle *);
int imortal_receiver_lease_destroy(const struct imortal_receiver_lease_handle *);
#endif
