#ifndef IMORTAL_RECEIVER_STAGED_AUTHORITY_V2_H
#define IMORTAL_RECEIVER_STAGED_AUTHORITY_V2_H
#include "control_authority_channel.h"
#include <sys/types.h>
struct imortal_receiver_staged_authority_v2 {
 unsigned used,prepared,finished,role;
 pid_t owner;
 struct imortal_control_authority_channel pin;
};
/* I_Mortal trusted native child only, not app/model/browser/FFI.
 * Prepare BEFORE readiness: validate independently enrolled PUBLIC FD10 profile,
 * reject aliases, remove FD10 for Node/principal; control retains CLOEXEC.
 * Finish only AFTER independent group release: revalidate, ensure others still
 * have no FD10/alias, and clear CLOEXEC only for control's fixed sealed loader.
 * Each phase is one attempt, bound to creator process/main thread. No paths,
 * descriptor selectors, callbacks, credentials, private keys or signing input.
 * Public creator metadata is not actual-writer authentication or admission.
 * These helpers never read a message or grant approval. Actual staged-group,
 * root/bootstrap, kernel guardian and fixed loader integration remain required.
 * Never reset/retry after failure; retire the whole group. */
int imortal_receiver_staged_authority_v2_prepare(struct imortal_receiver_staged_authority_v2 *,unsigned,const struct imortal_control_authority_channel *);
/* Non-consuming post-stage/pre-readiness recheck. Does not finish the handoff,
 * change flags, announce readiness or grant independent approval. */
int imortal_receiver_staged_authority_v2_check(const struct imortal_receiver_staged_authority_v2 *);
int imortal_receiver_staged_authority_v2_finish(struct imortal_receiver_staged_authority_v2 *);
#endif
