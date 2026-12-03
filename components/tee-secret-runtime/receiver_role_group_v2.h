#ifndef IMORTAL_RECEIVER_ROLE_GROUP_V2_H
#define IMORTAL_RECEIVER_ROLE_GROUP_V2_H
#include "receiver_role_group.h"
#include "control_authority_channel.h"
struct imortal_receiver_role_group_v2 {unsigned used;struct imortal_receiver_role_group core;};
/* Trusted native nonroot main-thread supervisor only; never model/app/FFI.
 * One attempt/state, NNP and zero capabilities. Fixed compiled Node/principal/
 * control entries, independently admitted PUBLIC FD10 transport profile required.
 * Parent authority FD is CLOEXEC/nonblocking seqpacket/passcred with exact
 * timeouts. No aliases, including guardian descriptors. Typed currentness and
 * containment/stop/empty guardian ports remain mandatory and unchanged.
 * Before entry, Node/principal close FD10 and prove no alias remains; control
 * alone clears FD10 CLOEXEC for its fixed sealed V2 loader. Other role-specific
 * inventory/roots/guards are still mandatory in each actual entry.
 * Creator metadata is NOT actual-writer authentication, attestation or approval.
 * Any exit/failure uses existing pidfd whole-group retirement; uncertain stop
 * is never retried. 1=retirement verified only, no key/signing/trade authority.
 * Guardian/context/state live through observation. External watchdog must bound
 * parent callbacks; actual independent cgroup/descendant acceptance mandatory. */
int imortal_receiver_role_group_v2_run(struct imortal_receiver_role_group_v2 *,unsigned,
 int (*const [3])(void *),int (*)(unsigned,const struct imortal_provider_child [3],void *),void *,
 const struct imortal_receiver_group_guardian *,const struct imortal_control_authority_channel *);
int imortal_receiver_role_group_v2_observe(struct imortal_receiver_role_group_v2 *);
#endif
