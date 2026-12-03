#ifndef IMORTAL_RECEIVER_WATCHDOG_H
#define IMORTAL_RECEIVER_WATCHDOG_H
#include "provider_watchdog.h"
/* Dedicated receiver lifecycle only: 250..60000 ms monotonic deadline.
 * Same exclusively owned child pidfd/bootstrap contract as provider_watchdog.
 * SIGPIPE must already be blocked/ignored. Clean exit is NOT authorization.
 * Reaping can remain pending: caller must retain and supervise owned handles.
 * No process-group/cgroup guarantee; stalled parent needs external containment.
 */
int imortal_receiver_watchdog(int pidfd,int bootstrap,unsigned timeout_ms,
                              struct imortal_provider_retirement *);
#endif
