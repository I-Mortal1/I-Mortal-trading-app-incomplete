#ifndef IMORTAL_CONTROL_AUTHORITY_GUARDED_H
#define IMORTAL_CONTROL_AUTHORITY_GUARDED_H
#include "control_authority_exchange.h"
/* Trusted future V2 guarded continuation ONLY. Stage a fresh public exchange
 * before guard installation, then use this entry with the same private state.
 * First call lock after process guard installation; it installs the existing
 * Landlock filesystem guard with storage=-1 (no file-content grants). No retry
 * or fallback if confinement fails. Inherited-descriptor admission remains a
 * separate mandatory launcher responsibility (Landlock is not retroactive).
 * Requires actual runtime_guard_check/owner on EVERY step, fixed FD10 kernel
 * identity/creator, original whole-exchange budget and existing sender/response
 * signature/current-key checks. No post-guard getpeername/poll/open, sockets,
 * env/key paths or new callback admission. No fallback to pre-guard execution.
 * 0 pending,-1 terminal,1 scoped signed public decision ONLY. Still not a V2
 * host/factory/admission implementation: legacy inventories reject FD10, issuer
 * and replay/attestation/runtime/client acceptance remain independently required.
 */
int imortal_control_authority_guarded_step(struct imortal_control_authority_exchange *,uint64_t *);
int imortal_control_authority_guarded_lock(void);
/* Separate fixed V2 metadata policy; no wire selector or caller path. Shares
 * once-only lock with legacy entry, never switches/widens an installed policy.
 * Allows proc task+FD directory enumeration only, no file-content/storage rights.
 * Full role-specific descriptor/peer admission still independently required. */
int imortal_control_authority_guarded_lock_v2(void);
/* Public health query only; cannot install/remove/bypass either guard. */
int imortal_control_authority_guarded_ready(void);
int imortal_control_authority_guarded_metadata_ready(void);
#endif
