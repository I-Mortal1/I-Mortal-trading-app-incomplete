#ifndef IMORTAL_RECEIVER_PRINCIPAL_H
#define IMORTAL_RECEIVER_PRINCIPAL_H
#include "receiver_control.h"
#define IMORTAL_PRINCIPAL_CLAIM_SIZE 352
#define IMORTAL_PRINCIPAL_PROJECTION_SIZE 1296
/* Public serialization only. Claim comes from the independently admitted
 * native factory, NEVER a browser/model identity label. */
int imortal_receiver_principal_claim(const struct imortal_receiver_result_claim *,uint8_t [352]);
int imortal_receiver_principal_challenge(const struct imortal_receiver_result_claim *,const uint8_t *,size_t,struct imortal_registry_challenge *);
/* Separate, explicitly enrolled principal-projection key. Checkpoint/result
 * key enrollment does not enroll this role. Current MUST independently verify
 * actual account/device/session/agent mapping, revision/revocation and exact
 * projection digest. Signature/admission alone is insufficient. No tokens,
 * signer handles, private keys or new transport descriptors are exposed.
 * Mandatory external supervisor terminates stalled callbacks. */
typedef int (*imortal_receiver_principal_current)(struct imortal_receiver_result_claim,const uint8_t [32],void *);
int imortal_receiver_principal_verify(const struct imortal_receiver_result_claim *,
 const struct imortal_registry_profile *,const uint8_t *,size_t,
 imortal_registry_clock,imortal_registry_admission,imortal_receiver_principal_current,
 void *,struct imortal_receiver_principal *);
/* Trusted immutable factory-owned context, preloaded before sandbox entry.
 * Exact callback ABI accepted by imortal_receiver_control_begin. No Python
 * embedding, process launch, network connect or file loading occurs here. */
struct imortal_receiver_principal_mapper {
 struct imortal_registry_profile profile;
 uint8_t projection[1296];
 imortal_registry_clock clock;
 imortal_registry_admission admission;
 imortal_receiver_principal_current current;
 void *context;
};
int imortal_receiver_principal_resolve(struct imortal_receiver_result_claim,
 struct imortal_receiver_principal *,void *);
#endif
