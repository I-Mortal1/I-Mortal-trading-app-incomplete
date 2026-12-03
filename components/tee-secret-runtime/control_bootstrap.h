#ifndef IMORTAL_CONTROL_BOOTSTRAP_H
#define IMORTAL_CONTROL_BOOTSTRAP_H
#include "receiver_principal.h"
#define IMORTAL_CONTROL_BOOTSTRAP_SIZE 2416
/* Wire enums, NOT native SO_TYPE values (SEQPACKET is not generally 2). */
enum imortal_control_channel_kind {IMORTAL_CONTROL_STREAM=1,IMORTAL_CONTROL_SEQPACKET=2};
struct imortal_control_bootstrap {
 unsigned startup_ms;
 enum imortal_control_channel_kind service_kinds[2];
 uint8_t policy_binding[32];
 struct imortal_receiver_result_claim claim;
 struct imortal_receiver_result_channel channels[5]; /* fixed FD3..7 */
 struct imortal_provider_authority authorities[2];
 struct imortal_registry_profile result,principal;
};
/* Public-data decoder only, before protected input. No callbacks, private keys,
 * bearer tokens, paths, endpoints, FD selectors or code fields exist. Exact
 * size/version/reserved fields and canonical native claim/public P256 profiles
 * mandatory. No default/self enrollment: caller MUST separately verify approved
 * sealed FD9 hash, policy binding, actual kernel channels, fresh independent key
 * admission/current mapping and compiled service-port composition. Success is
 * SYNTAX/PUBLIC KEY VALIDITY ONLY, not measured admission or signing permission.
 * Output is zero on denial. Caller uses disjoint input/output buffers.
 */
int imortal_control_bootstrap_decode(const uint8_t *,size_t,struct imortal_control_bootstrap *);
#endif
