#ifndef IMORTAL_CONTROL_LOCAL_MEASUREMENTS_H
#define IMORTAL_CONTROL_LOCAL_MEASUREMENTS_H
#include "control_observation.h"
#include "control_admission.h"
struct imortal_control_local_measurements {
 struct imortal_control_observation kernel;
 unsigned char native_elf[32],configuration[32];
};
/* Trusted pre-guard backend only; no app/model API. Fixed existing collectors,
 * no caller paths/FDs/callbacks. Bracket executable/config hashes with matching
 * kernel snapshots. Matching snapshots are NOT atomic attestation. Zero output
 * on denial; no approval/profile/default authority is created. Guardian required. */
int imortal_control_local_collect(struct imortal_control_local_measurements *);
/* Compare ONLY the measured subset against a separately admitted expectation.
 * Caller must authenticate and independently validate the full admission.
 * Does NOT verify creator/channel, epoch, image/dependencies, ports, policy,
 * guardian, claim, budgets, currentness, signature or attestation. In particular,
 * bootstrap creator and process parent are NEVER substituted for authority peer.
 * Success means subset equality only, never production enrollment/permission.
 * Pure comparator may be used on all platforms; live collection is Linux host. */
int imortal_control_local_matches(const struct imortal_control_local_measurements *,const struct imortal_control_admission *);
#endif
