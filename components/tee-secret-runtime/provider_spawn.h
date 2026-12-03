#ifndef IMORTAL_PROVIDER_SPAWN_H
#define IMORTAL_PROVIDER_SPAWN_H
#include <sys/types.h>
struct imortal_provider_child {pid_t pid;int pidfd,bootstrap;};
/* Dedicated single-threaded, nonroot native supervisor ONLY. No Go/Python/JVM
 * embedding or untrusted input. Returns 1 to parent with owned pidfd/bootstrap
 * writer, 0 to child only after watchdog release, -1 on failure. No fork/pidfd_open
 * fallback. If pid>0 even after -1, caller still owns returned handles and MUST
 * retire/reap that child. Parent must retain supervision through reaping.
 * Child must establish approved FD inventory, sandbox and guard before secrets.
 * This is not a measured launcher, factory, approval or authority interface. */
int imortal_provider_spawn(struct imortal_provider_child *);
#endif
