#ifndef IMORTAL_STAGED_REPLAY_CLIENT_V1_H
#define IMORTAL_STAGED_REPLAY_CLIENT_V1_H
#include <stdint.h>
#include <stdatomic.h>
#include "staged_decision_v1.h"
struct imortal_staged_replay_client_attempt_v1 { atomic_uint used; };
struct imortal_staged_replay_client_pin_v1 {
 uint64_t device,inode;
 uint32_t creator_pid,creator_uid,creator_gid,writer_pid,writer_uid,writer_gid,timeout_ms;
 uint8_t scope[32];
};
/* I_Mortal trusted pre-guard native adapter, fixed FD12 ONLY. Zero-init attempt
 * once. All inputs/state valid, disjoint and stable. Bootstrap independently
 * enrolls exact socket creator and actual reply writer. No wire-derived pins,
 * endpoint/path/descriptor selection, listener, key/private material or app FFI.
 * Requires nonroot single-threaded main process, NNP and no active caps.
 * Checks fixed procfs task/FD metadata; rejects socket aliases without closing
 * caller handles. No arbitrary filesystem capability is exposed.
 * Uses one OS getrandom public challenge, one request, no retry/refund/fallback.
 * Return1 means request-bound local reply ONLY; NOT independent replicated
 * durability, anti-rollback, current trust, attestation or release permission.
 * Existing production inventories do NOT admit FD12; deployment stays pending.
 */
int imortal_staged_replay_client_v1_burn(struct imortal_staged_replay_client_attempt_v1 *,const struct imortal_staged_replay_client_pin_v1 *,const uint8_t [32],const uint8_t [32],uint64_t);
/* I_Mortal fixed replay composition; no caller-selected storage implementation.
 * Clock/current-trust ports are independently authenticated compiled services,
 * never app/model callbacks. Snapshots all public inputs before invoking ports.
 * Zero-init once; all buffers disjoint/stable. Return1 is verified local replay
 * reservation only, NOT runtime observation, production admission or signing.
 * External containment bounds callbacks. FD12 remains unaccepted by factories.
 */
struct imortal_staged_replay_decision_attempt_v1 { atomic_uint used; };
int imortal_staged_replay_decision_v1_verify_once(struct imortal_staged_replay_decision_attempt_v1 *,const struct imortal_staged_decision_profile_v1 *,const struct imortal_staged_admission_claim_v1 *,const uint8_t *,size_t,const struct imortal_staged_replay_client_pin_v1 *,imortal_staged_decision_clock_v1,imortal_staged_decision_current_v1,void *);
#endif
