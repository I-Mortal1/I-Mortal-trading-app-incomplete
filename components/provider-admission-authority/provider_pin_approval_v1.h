#ifndef IMORTAL_PROVIDER_PIN_APPROVAL_V1_H
#define IMORTAL_PROVIDER_PIN_APPROVAL_V1_H
#include "admission_acceptor_v1.h"
#include "provider_admission.h"
struct imortal_provider_pin_profile_v1 {
 struct imortal_provider_authority authorities[2];
 uint8_t workload[32],role_bindings[2][32],scope[32];
 uint32_t receiver_pid,origin_uid,origin_gid;
 uint64_t time_namespace_device,time_namespace_inode;
};
/* I_Mortal PUBLIC channel codec only. Two role-separated SHA256 digests bind
 * exact file device/inode + canonical IMAH0001 bytes. Profile is independently
 * admitted, never enrolled from the pin/receipt. Outputs disjoint from inputs.
 * A digest establishes no provenance, currentness, approval or signing authority.
 */
int imortal_provider_pin_channels_v1(const struct imortal_provider_pin_profile_v1 *,const struct imortal_admission_capsule_pin_v1 *,uint8_t [2][32]);
/* I_Mortal guarded approval BROKER CHILD only, never the pre-guard accepting
 * host/app/model/FFI. Dedicated process, active existing guard, one attempt.
 * Same independently accepted kernel monotonic clock domain as the receiver is
 * mandatory. Native currentness must verify actual enrolled runtime/kernel/pin
 * facts, key purpose/revocation and already-issued challenges. Consume must
 * atomically burn both requests in independent durable rollback-resistant state.
 * No accepting defaults, nonce issuer, signer, transport, key loader or launcher.
 * Stable inputs/disjoint valid output; first-attempt denial zeroes output.
 * Callback stalls require external retirement; uncertain claims are never reset.
 * Success is PUBLIC proof verification, not verified IPC or wallet authority.
 */
int imortal_provider_pin_approval_once_v1(const struct imortal_provider_pin_profile_v1 *,const struct imortal_admission_capsule_pin_v1 *,const struct imortal_provider_request [2],const struct imortal_provider_receipt [2],imortal_provider_clock,imortal_provider_current,imortal_provider_consume,void *,struct imortal_admission_capsule_pin_v1 *);
#endif
