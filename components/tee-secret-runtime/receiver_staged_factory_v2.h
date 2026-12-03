#ifndef IMORTAL_RECEIVER_STAGED_FACTORY_V2_H
#define IMORTAL_RECEIVER_STAGED_FACTORY_V2_H
#include "receiver_staged_guardian_v2.h"
#include "receiver_staged_authority_v2.h"
#include "receiver_sealed_entry_v2.h"
struct imortal_receiver_staged_factory_v2 {
 unsigned used;
 struct imortal_receiver_staged_guardian_v2 lifecycle;
};
/* I_Mortal mandatory measured native adapters, no defaults. Stage establishes
 * the independently approved root while preserving private staging/barrier FDs.
 * Admission independently checks all actual staged child identities/currentness,
 * workload measurements, cgroup membership and scopes BEFORE parent release.
 * Public pins and metadata are not independent approval or signing authority.
 * No app/model/browser/FFI, command/path/env/secret/private-key interfaces. */
int imortal_receiver_native_stage_v2(unsigned,const struct imortal_receiver_sealed_plan_v2 *);
int imortal_receiver_native_staged_admit_v2(const struct imortal_provider_child [3],
 const struct imortal_receiver_sealed_plan_v2 [3],const uint8_t [3][32],
 const struct imortal_control_authority_channel *);
/* Fixed stage/entries/admission only. Snapshots public plans and scopes before
 * callbacks; adapters receive separate copies whose mutation denies entry.
 * FD10 is removed for Node/principal before readiness and inherited by control
 * only after independent release. Actual kernel guardian adapter remains fixed.
 * One attempt. State/guardian handles outlive uncertain retirement. External
 * watchdog must bound callbacks. 1=verified retirement only, never admission,
 * enrollment, signing, successful trade or complete runtime acceptance. */
int imortal_receiver_staged_factory_v2_run(struct imortal_receiver_staged_factory_v2 *,unsigned,
 const struct imortal_receiver_sealed_plan_v2 [3],const uint8_t [3][32],
 const struct imortal_control_authority_channel *,const struct imortal_receiver_group_guardian *,
 int,const struct imortal_receiver_cgroup_pin *);
int imortal_receiver_staged_factory_v2_observe(struct imortal_receiver_staged_factory_v2 *);
#endif
