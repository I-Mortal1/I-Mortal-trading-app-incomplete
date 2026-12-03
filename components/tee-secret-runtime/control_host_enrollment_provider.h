#ifndef I_MORTAL_CONTROL_HOST_ENROLLMENT_PROVIDER_H
#define I_MORTAL_CONTROL_HOST_ENROLLMENT_PROVIDER_H
#include "control_host_v2.h"
/* I_Mortal mandatory compiled provider contract, NOT a wire format or plugin API.
 * Snapshot contains only independently authenticated PUBLIC expected identities;
 * never fill it by trusting local discovery, FD9, incoming evidence or a UI flag.
 * Provider verifies measured runtime/root/config/policy and current independent
 * service enrollment. Capture1 transfers one private native context; all other
 * results transfer nothing. Context/ports live through the host's sole retirement.
 * Retire must handle malformed/NULL contexts safely, and remain available after
 * expiry/revocation. External guardian bounds every potentially blocked call.
 * I_Mortal durable ownership rule: capture must reserve the exact independently
 * admitted account/runtime/attempt scope durably BEFORE exposing a context.
 * Failed/partial capture, timeout, crash, lost acknowledgement or uncertain
 * retirement leaves that scope fenced across process/host restarts. A process
 * static once flag is not durable replay/retirement fencing. Retire returns 1
 * only after independently confirmed scoped retirement and durable readback;
 * otherwise the authority retains quarantine for independent reconciliation.
 * No automatic recapture/retry, scope widening or caller-cleared quarantine.
 * Different independently admitted scopes need not be globally blocked.
 * Guardian cleanup/reconciliation must not depend on model/provider availability
 * or current consent remaining valid. Audit only approved public outcome IDs,
 * never context addresses, credentials, private policy or signing material.
 * No private key/credential bytes or app/model-accessible policy/handle objects.
 * All symbols below intentionally have NO implementation/default in this file.
 * A final host cannot link without the independently reviewed real provider.
 * I_Mortal mandatory policy/image separation: capture/current/configuration
 * must bind exact independently approved executable/runtime image, authority
 * role, operative-policy version/epoch/digest and actual kernel mount/descriptor
 * facts. Package runtimeRole/agentOrModelMountAllowed flags, readonly directory
 * metadata, local hashes or an administrator/caller Boolean are NOT admission.
 * Never relabel a broker/authority root as an agent root; no policy artifact,
 * context, descriptor, debug/memory access or service credential may cross into
 * the model. Missing independent image/mount/current-policy facts deny before
 * entry/provider access. Keep retirement available despite denial/revocation.
 * This backend contract applies to all-five client platforms/browser; every
 * native implementation and hardware/runtime composition still needs acceptance.
 */
struct I_Mortal_control_enrollment_snapshot {
    struct imortal_receiver_root_policy root;
    uint8_t configuration_sha256[32],policy_binding[32];
    unsigned total_ms;
};
int I_Mortal_control_enrollment_capture(struct I_Mortal_control_enrollment_snapshot *,void **);
int I_Mortal_control_enrollment_current(const uint8_t [32],void *);
int I_Mortal_control_enrollment_retire(const uint8_t [32],void *);
int I_Mortal_control_enrollment_configuration(struct imortal_control_bootstrap_v2,const uint8_t [32],void *);
int I_Mortal_control_enrollment_clock(uint64_t *,void *);
int I_Mortal_control_enrollment_message_current(struct imortal_provider_authority,struct imortal_receiver_message,void *);
int I_Mortal_control_enrollment_registry_admitted(struct imortal_registry_profile,void *);
int I_Mortal_control_enrollment_identity(struct imortal_receiver_result_claim,void *);
int I_Mortal_control_enrollment_adopt(struct imortal_receiver_result_claim,struct imortal_registry_challenge,uint64_t,void *);
int I_Mortal_control_enrollment_adoption_current(struct imortal_receiver_result_claim,struct imortal_registry_challenge,uint64_t,void *);
int I_Mortal_control_enrollment_principal_current(struct imortal_receiver_result_claim,const uint8_t [32],void *);
int I_Mortal_control_enrollment_publisher_current(struct imortal_receiver_result_channel,struct imortal_receiver_result_claim,void *);
#endif
