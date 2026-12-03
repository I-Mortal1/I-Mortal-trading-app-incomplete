#ifndef IMORTAL_RECEIVER_SUPERVISOR_H
#define IMORTAL_RECEIVER_SUPERVISOR_H
#include "provider_spawn.h"
#include "provider_watchdog.h"
#include <stdint.h>
struct imortal_receiver_supervision {
 unsigned used,completed;
 struct imortal_provider_child child;
 struct imortal_provider_retirement retirement;
};
/* Dedicated nonroot single-threaded native supervisor; never an app/model API.
 * Zero-initialize once; every attempt burns state. Independently approved public
 * hashes are snapshotted before spawn. Preparation is mandatory compiled trusted
 * code, bounded/nonblocking, not command/plugin data. Child preparation must map
 * fixed descriptors and null stdio for receiver_exec. Parent preparation closes
 * child-only copies while retaining live peers and owned supervisor handles.
 * Watchdog arms before blocked-child release. No fallback, keys or credentials.
 * Parent preparation can stall: independent whole-host containment is required.
 * Retain pidfd/bootstrap if pid>0 and !retirement.reaped; retire/reap before
 * freeing state. Kernel-uninterruptible tasks cannot be guaranteed reaped.
 * Completed means clean lifecycle only, never identity/admission/authorization.
 * No installed service, peer factory, cgroup or all-platform acceptance supplied.
 */
int imortal_receiver_supervise(struct imortal_receiver_supervision *,unsigned timeout_ms,
 const uint8_t executable_sha256[32],const uint8_t bootstrap_sha256[32],
 int (*child_prepare)(void *),int (*parent_prepare)(void *),void *context);
#endif
