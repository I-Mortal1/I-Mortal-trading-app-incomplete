#ifndef IMORTAL_PROVIDER_STAGED_GROUP_H
#define IMORTAL_PROVIDER_STAGED_GROUP_H
#include "provider_staged_spawn.h"
#include "receiver_role_group.h"
struct imortal_provider_staged_group {
 unsigned used,busy,owned,handles_changed,stop_attempted,stop_acknowledged,retired,observations;
 pid_t owner;
 struct imortal_provider_staged_child children[3];
 unsigned ready[3],reaped[3];
 struct imortal_receiver_group_guardian guardian;
 struct imortal_receiver_guardian_fd identity[4];
};
/* I_Mortal native operator/supervisor only, no app/model/browser/FFI.
 * Compiled stage/entry/approval ports only; no commands, secrets or key input.
 * Actual stage -> three authenticated notices -> independent approval -> release.
 * Readiness alone is never approval. Scope values are approved PUBLIC per-role
 * bindings and must be distinct. All three staging callbacks run before approval.
 * Guardian must verify independent nondelegated cgroup/currentness/containment,
 * supervisor exclusion and real descendant emptiness. Boolean ports are fixtures.
 * ANY failure or child exit kills direct peers and requests outer stop once.
 * 1=verified retirement only, not admission/trading/success. Unreaped descriptors
 * remain owned by state; retain state/guardian FDs and call observe. No stop retry.
 * External whole-host watchdog MUST bound blocking native callbacks. Deadline
 * covers spawning, readiness, approval, release and execution, not just execution.
 * This does not install roots, cgroups, production admission or a client bridge.
 */
int imortal_provider_staged_group_run(struct imortal_provider_staged_group *,unsigned,
 const uint8_t [3][32],int (*)(unsigned,void *),int (*const [3])(void *),
 int (*)(const struct imortal_provider_child [3],void *),void *,
 const struct imortal_receiver_group_guardian *);
int imortal_provider_staged_group_observe(struct imortal_provider_staged_group *);
#endif
