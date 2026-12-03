#ifndef IMORTAL_RECEIVER_SEALED_GROUP_V2_H
#define IMORTAL_RECEIVER_SEALED_GROUP_V2_H
#include "receiver_guardian_group_v2.h"
#include "receiver_sealed_entry_v2.h"
struct imortal_receiver_sealed_group_v2 {
 unsigned used;
 struct imortal_receiver_guardian_group_v2 guardian;
};
/* I_Mortal fixed native composition, never app/model/browser/FFI.
 * No caller-selected role entries. Copies exactly three independently approved
 * PUBLIC plans before guardian/preparation callbacks, then uses only fixed
 * Node/principal/control sealed entries. Preparation remains compiled trusted
 * supervisor code; it must prepare the fixed descriptors and approved staging.
 * The mandatory compiled child root adapter below checks/activates a staged root;
 * parent preparation alone cannot establish different roots in existing children.
 * It cannot approve its own pins. No namespace discovery, root installation,
 * credentials, commands, paths, key or signing input is supplied here.
 * Existing real kernel guardian/currentness/containment/stop checks apply.
 * State and guardian descriptors live through retirement observation. One
 * attempt; 1 means verified retirement only, never successful admission/trade.
 */
/* Mandatory independently reviewed native child-root adapter. No default or
 * fixture implementation is provided by production code. Actual child staging
 * and independent identity approval must precede final group release; this late
 * hook cannot make an unstaged child independently approved. The current spawn
 * path does not supply that staging phase. Return exactly 1 only for an already
 * independently staged/approved root/namespace; the loader still rechecks it.
 * Receives a separate immutable public policy copy; changes deny entry even
 * when returning 1. Must preserve inventory and consume staging handles.
 * A PUBLIC root identity is not permission to enter a namespace. */
int imortal_receiver_role_root_enter_v2(unsigned,const struct imortal_receiver_root_policy *);
int imortal_receiver_sealed_group_v2_run(struct imortal_receiver_sealed_group_v2 *,unsigned,
 const struct imortal_receiver_sealed_plan_v2 [3],
 int (*)(unsigned,const struct imortal_provider_child [3],void *),void *,
 const struct imortal_receiver_group_guardian *,int,const struct imortal_receiver_cgroup_pin *,
 const struct imortal_control_authority_channel *);
int imortal_receiver_sealed_group_v2_observe(struct imortal_receiver_sealed_group_v2 *);
#endif
