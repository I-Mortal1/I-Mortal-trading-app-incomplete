#ifndef IMORTAL_RECEIVER_CGROUP_BINDING_H
#define IMORTAL_RECEIVER_CGROUP_BINDING_H
#include "receiver_cgroup_observer.h"
struct imortal_receiver_cgroup_pin {
 uint64_t device,directory_inode,events_inode;
 unsigned directory_uid,directory_gid;
};
/* External trusted guardian only. Pins MUST come from independently approved
 * enrollment, not local discovery. Snapshot supplied pins, verify actual cgroup2
 * directory identity/owner and open ONLY the fixed child cgroup.events with
 * NOFOLLOW/CLOEXEC/read-only. No path or command input, writes or control.
 * Caller exclusively owns the directory FD and forbids concurrent replacement.
 * Return 1 is a momentary observation of the pinned child, not enrollment,
 * nondelegation, supervisor exclusion, current trust, stop ACK or retirement.
 * Output invalid on failure: never interpret zeroed error data as emptiness.
 * Directory FD remains caller-owned; temporary events descriptor always closes.
 * A guardian must also exclude rename/migration races and recheck current trust.
 */
int imortal_receiver_cgroup_bound_read(int,const struct imortal_receiver_cgroup_pin *,struct imortal_receiver_cgroup_events *);
#endif
