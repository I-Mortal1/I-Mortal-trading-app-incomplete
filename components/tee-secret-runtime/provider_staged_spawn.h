#ifndef IMORTAL_PROVIDER_STAGED_SPAWN_H
#define IMORTAL_PROVIDER_STAGED_SPAWN_H
#include "provider_spawn.h"
#include <stdint.h>
struct imortal_provider_staged_child {
 struct imortal_provider_child child;
 int readiness;
 pid_t owner;
 unsigned used,notice_consumed,role,uid,gid;
 uint8_t scope[32];
 uint64_t device[3],inode[3];
};
/* I_Mortal trusted single-thread native supervisor only, never app/model/FFI.
 * Stage is compiled trusted bootstrap code, never commands/plugins/AI input.
 * Actual clone3/pidfd, no fallback. Child runs stage BEFORE announcing readiness
 * and waiting on the release barrier. Stage must return exactly 1; it must not
 * access credentials or sign. Readiness is an authenticated progress notice,
 * NOT independent approval or proof of roots/sandbox/attestation.
 * Parent returns 1 immediately and owns pidfd/bootstrap/readiness; child returns
 * 0 only AFTER release; -1 denies. Even on failure, pid>0 means caller MUST retire
 * and reap. Parent must enforce an external deadline throughout staging/approval.
 * Stage must preserve its private staging/barrier FDs; fixed production staging
 * adapter and full group/guardian integration are still required. */
int imortal_provider_staged_spawn(struct imortal_provider_staged_child *,unsigned,
 const uint8_t [32],int (*)(unsigned,void *),void *);
/* Nonblocking, at most one consumed packet, exact scope + actual SCM_CREDENTIALS
 * writer pid/uid/gid. 1=notice observed only; 0=not ready OR denied. No release,
 * signing, approval or automatic retry/reset is performed. All handles remain
 * caller-owned until explicit retirement. */
int imortal_provider_staged_ready(struct imortal_provider_staged_child *);
#endif
