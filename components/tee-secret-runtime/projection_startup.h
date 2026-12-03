#ifndef IMORTAL_PROJECTION_STARTUP_H
#define IMORTAL_PROJECTION_STARTUP_H
#include "projection_wait.h"
struct imortal_projection_startup {
 unsigned used,busy,terminal;
 pid_t owner,thread;
 struct imortal_projection_wait wait;
 struct imortal_receiver_result_channel result,control;
 struct imortal_provider_authority authorities[2];
 struct imortal_registry_profile root;
 struct imortal_receiver_lease_ports lease;
 struct imortal_receiver_principal_mapper mapper;
};
/* Trusted measured native-control startup only. Zero-initialize once. Copies
 * all public factory profiles/ports before callbacks; separate port contexts
 * are preserved. No paths, keys, env or model callback selection.
 * Begin=staged ONLY. Step 0=pending, 1=guarded factory initialized ONLY,
 * -1=terminate/retire with no fallback. ORIGINAL bootstrap/guard/AUTH/adoption/
 * lease rules remain mandatory. On readiness deny, FD7 remains caller-owned;
 * projection_start owns/closes it if invoked. Caller must terminate on ANY deny,
 * including a denial after irreversible guard entry. External pidfd/whole-host
 * deadline must interrupt callbacks and bound the complete group.
 */
int imortal_projection_startup_begin(struct imortal_projection_startup *,unsigned,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_channel *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 const struct imortal_receiver_lease_ports *,const struct imortal_receiver_principal_mapper *,
 imortal_projection_bootstrap_current,void *);
int imortal_projection_startup_step(struct imortal_projection_startup *);
#endif
