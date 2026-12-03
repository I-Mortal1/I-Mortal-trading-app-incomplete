#ifndef IMORTAL_PROVIDER_WATCHDOG_H
#define IMORTAL_PROVIDER_WATCHDOG_H
struct imortal_provider_retirement {unsigned kill_requested,reaped;};
/* Supervisor-only Linux primitive, NOT admission authority. Trusted launcher
 * supplies an exclusively owned direct-child pidfd (ideally CLONE_PIDFD at
 * creation) and its nonblocking CLOEXEC bootstrap pipe writer. Child must be
 * blocked on that pipe before doing admission work. Supervisor must already
 * block/ignore SIGPIPE; this policy is checked without changing it. FDs borrowed.
 * Returns 1 only for a clean child exit observed before the armed deadline;
 * this NEVER authorizes key release or proves successful admission. On failure
 * after child validation requests SIGKILL via pidfd, tries nonblocking reap and
 * returns 0. Caller must retain supervision/reap if retirement.reaped is false.
 * Kernel-uninterruptible tasks cannot be guaranteed immediately retired. */
int imortal_provider_watchdog(int pidfd,int bootstrap,unsigned timeout_ms,
    struct imortal_provider_retirement *);
#endif
