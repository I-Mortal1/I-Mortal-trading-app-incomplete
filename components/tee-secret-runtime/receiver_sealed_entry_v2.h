#ifndef IMORTAL_RECEIVER_SEALED_ENTRY_V2_H
#define IMORTAL_RECEIVER_SEALED_ENTRY_V2_H
#include "receiver_root_policy.h"
struct imortal_receiver_sealed_plan_v2 {
 struct imortal_receiver_root_policy root;
 uint8_t executable_sha256[32],bootstrap_sha256[32];
};
/* I_Mortal fixed native child entry, never app/model/browser/FFI.
 * Context is exactly three independently approved PUBLIC plans (Node/principal/
 * control). All source FDs CLOEXEC: Node20..23; principal30..33; control40..46.
 * Executable/bootstrap slots are20/21,30/31,45/46. Other slots are connected Unix
 * service channels. Control alone retains inherited authority FD10; others have
 * no10. Exact nullstdio, source inventory/seals/types/identities are mandatory.
 * Caller must already establish each approved readonly role root/namespace.
 * Copies plans, maps fixed sources, closes ALL staging handles, then calls only
 * the existing fixed sealed loader. No arbitrary FD selectors/argv/env/paths.
 * Once/process. No successful return: real exec replaces process; any return
 * denies and closes mapped targets. A partial map failure consumes staging FDs;
 * supervisor must retire the child/group, never retry. No keys/enrollment or
 * authority supplied. Native guardian and hardware admission remain mandatory. */
int imortal_receiver_sealed_node_v2(void *);
int imortal_receiver_sealed_principal_v2(void *);
int imortal_receiver_sealed_control_v2(void *);
#endif
