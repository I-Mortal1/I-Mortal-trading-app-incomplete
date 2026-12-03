#ifndef IMORTAL_RECEIVER_GUARDIAN_GROUP_V2_H
#define IMORTAL_RECEIVER_GUARDIAN_GROUP_V2_H
#include "receiver_guardian_adapter.h"
#include "receiver_role_group_v2.h"
struct imortal_receiver_guardian_group_v2 {
 unsigned used,busy;pid_t owner,thread;
 struct imortal_receiver_guardian_adapter adapter;
 struct imortal_receiver_group_guardian kernel;
 struct imortal_receiver_role_group_v2 roles;
};
/* Trusted nonroot NNP/zero-capability main-thread supervisor only, not an app,
 * model/browser/FFI API. One attempt/state; exclusively owned through reconcile.
 * Snapshot all public pins/compiled entries and ports BEFORE upstream callbacks.
 * Upstream.empty MUST be NULL. The fixed adapter alone supplies kernel-bound
 * emptiness; no accepting Boolean empty callback or locally discovered approval.
 * Directory/upstream FDs remain caller-owned and must outlive all observations;
 * child roles close them before entry. Actual independent cgroup nondelegation,
 * supervisor exclusion, containment/currentness/stop services remain mandatory.
 * 1 means retirement verified only, never signing or transaction authority.
 * No path, command, private key, credential, signing or raw observer override.
 * External whole-host guardian must bound blocking callbacks. No retry/reset. */
int imortal_receiver_guardian_group_v2_run(struct imortal_receiver_guardian_group_v2 *,unsigned,
 int (*const [3])(void *),int (*)(unsigned,const struct imortal_provider_child [3],void *),void *,
 const struct imortal_receiver_group_guardian *,int,const struct imortal_receiver_cgroup_pin *,
 const struct imortal_control_authority_channel *);
int imortal_receiver_guardian_group_v2_observe(struct imortal_receiver_guardian_group_v2 *);
#endif
