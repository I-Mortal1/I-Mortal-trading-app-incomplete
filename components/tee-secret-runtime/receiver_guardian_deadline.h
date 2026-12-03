/* I_Mortal independent guardian deadline candidate; UNSELECTED. */
#ifndef IMORTAL_RECEIVER_GUARDIAN_DEADLINE_H
#define IMORTAL_RECEIVER_GUARDIAN_DEADLINE_H
#include <stdint.h>
#include <sys/types.h>
struct imortal_receiver_guardian_deadline {
 unsigned used,armed,busy,retired,stop_taken,integrity_failed;
 pid_t owner,thread;
 uint64_t last_ns,deadline_ns;
 uint8_t group_binding[32];
};
/* Trusted dedicated guardian process only, outside supervisor/worker cgroups.
 * Zero-initialize once. Lifetime 1..60000 milliseconds, fixed at arm; no renew,
 * heartbeat, account/session extension or model-callable API. Linux BOOTTIME
 * includes suspend; failure/backwards time/expiry retires permanently.
 * group_binding is a public independently enrolled exact containment binding,
 * NOT a PID/path supplied by the worker and NOT an authorization capability.
 * ARM DOES NOT authenticate/enroll a group, create a timer or launch a guardian.
 * Its dedicated owner must poll independently with bounded scheduling. Merely
 * embedding this object in the supervisor does not fix the stalled-parent gap.
 * State and supplied binding must not overlap. Owner exclusively owns memory;
 * protect it through admitted runtime/TEE policy, never an app/FFI handle.
 * Observed binding/ownership/deadline-state substitution permanently poisons
 * this object; it cannot issue a stop intent. An independent enclosing guardian
 * must still retire the actual owned group through separately retained identity.
 * These checks do not protect against arbitrary same-process memory compromise.
 */
int imortal_receiver_guardian_deadline_arm(struct imortal_receiver_guardian_deadline *,unsigned,const uint8_t [32]);
/* 1 = local deadline still current only, never admission or signing authority. */
int imortal_receiver_guardian_deadline_current(struct imortal_receiver_guardian_deadline *);
/* Invalidate on separately authenticated revocation, channel loss or integrity
 * fault. No stop permission/command is issued here. No reset or descriptor IO. */
void imortal_receiver_guardian_deadline_retire(struct imortal_receiver_guardian_deadline *);
/* Exact binding and expiry/retirement required; consume the local stop intent
 * once BEFORE calling an external stop port, even if its result is uncertain.
 * This intent is NOT authenticated cgroup-kill authority. The admitted guardian
 * must separately recheck group FD identity, ownership/nondelegation and its
 * independently enrolled stop scope, then verify whole-group kernel emptiness.
 * Stop acknowledgment alone is never proof of retirement. No blind retry. */
int imortal_receiver_guardian_deadline_take_stop(struct imortal_receiver_guardian_deadline *,const uint8_t [32]);
#endif
