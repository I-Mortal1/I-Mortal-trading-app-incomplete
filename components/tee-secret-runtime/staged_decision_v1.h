#ifndef IMORTAL_STAGED_DECISION_V1_H
#define IMORTAL_STAGED_DECISION_V1_H
#include "staged_receipt_v1.h"
#include <stdatomic.h>
struct imortal_staged_decision_attempt_v1 { atomic_uint used; };
struct imortal_staged_decision_profile_v1 { struct imortal_staged_receipt_profile_v1 receipt; uint8_t authority_namespace[32]; };
typedef int (*imortal_staged_decision_clock_v1)(uint64_t *,void *);
typedef int (*imortal_staged_decision_current_v1)(struct imortal_staged_decision_profile_v1,const uint8_t [32],void *);
/* Insert-if-absent MUST commit durably once, across replicas/restarts, retaining
 * burns after uncertainty. Key binds stable enrolled authority namespace+nonce,
 * NOT epoch, claim, signer rotation or PID. No local/in-memory fallback. */
typedef int (*imortal_staged_decision_burn_v1)(const uint8_t [32],const uint8_t [32],uint64_t,void *);
/* I_Mortal trusted native coordinator, never a model/app/FFI capability. Zero
 * initialize attempt once. One call burns attempt even on denial/uncertainty.
 * All input/state buffers disjoint, stable and valid; no concurrent mutation.
 * Mandatory ports are independently authenticated, deadline-bound compiled
 * services, never caller/wire-selected callbacks. External containment must
 * bound callbacks; local five-second checks cannot interrupt blocked code.
 * Clock=trusted UTC seconds. current MUST check exact profile/purpose/claim and
 * independent revocation. Success is verified/replay-reserved public decision,
 * NOT observed runtime truth, native admission, custody or release permission.
 * Nonroot main thread only. No transport, signing, secret/env/file/shell access.
 */
int imortal_staged_decision_v1_verify_once(struct imortal_staged_decision_attempt_v1 *,const struct imortal_staged_decision_profile_v1 *,const struct imortal_staged_admission_claim_v1 *,const uint8_t *,size_t,imortal_staged_decision_clock_v1,imortal_staged_decision_current_v1,imortal_staged_decision_burn_v1,void *);
#endif
