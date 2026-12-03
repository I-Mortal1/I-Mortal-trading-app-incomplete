#ifndef IMORTAL_RECEIVER_STAGED_GUARDIAN_V2_H
#define IMORTAL_RECEIVER_STAGED_GUARDIAN_V2_H
#include "provider_staged_group.h"
#include "receiver_guardian_adapter.h"
struct imortal_receiver_staged_guardian_v2 {
 unsigned used,busy;pid_t owner;
 struct imortal_receiver_guardian_adapter adapter;
 struct imortal_receiver_group_guardian kernel;
 struct imortal_provider_staged_group group;
};
/* I_Mortal trusted native main-thread supervisor only, never app/model/FFI.
 * Snapshots public scopes and compiled callbacks before external ports run.
 * Upstream.empty MUST be NULL. Only the fixed adapter supplies directory-bound
 * kernel cgroup emptiness; public pins require independent prior enrollment.
 * Stage/entries/admit are compiled trusted code, not commands/plugins/AI ports.
 * This connects staged ordering to kernel observations, not fixed receiver FD10/
 * loader/root staging or independently deployed containment/admission services.
 * Owned state/guardian FDs outlive uncertain retirement. No retries/reset.
 * External watchdog must bound callbacks. 1=verified retirement only, never
 * enrollment, key release, signing or successful execution/trading authority. */
int imortal_receiver_staged_guardian_v2_run(struct imortal_receiver_staged_guardian_v2 *,unsigned,
 const uint8_t [3][32],int (*)(unsigned,void *),int (*const [3])(void *),
 int (*)(const struct imortal_provider_child [3],void *),void *,
 const struct imortal_receiver_group_guardian *,int,const struct imortal_receiver_cgroup_pin *);
int imortal_receiver_staged_guardian_v2_observe(struct imortal_receiver_staged_guardian_v2 *);
#endif
