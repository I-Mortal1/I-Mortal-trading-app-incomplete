#ifndef IMORTAL_RECEIVER_ROLE_GROUP_H
#define IMORTAL_RECEIVER_ROLE_GROUP_H
#include "provider_group.h"
#include <stdint.h>
enum {IMORTAL_RECEIVER_NODE_ROLE=1,IMORTAL_RECEIVER_PRINCIPAL_ROLE=2,IMORTAL_RECEIVER_CONTROL_ROLE=3};
struct imortal_receiver_group_guardian {
 uint8_t binding[32];
 unsigned fd_count;
 int supervisor_only_fds[4];
 int (*current)(const uint8_t [32],void *);
 int (*contains)(const uint8_t [32],const struct imortal_provider_child [3],void *);
 int (*stop)(const uint8_t [32],void *);
 int (*empty)(const uint8_t [32],void *);
 void *context;
};
struct imortal_receiver_guardian_fd {uint64_t device,inode;unsigned mode,uid,gid;};
struct imortal_receiver_role_group {
 unsigned used,busy,owns_group,stop_requested,stop_acknowledged,retired,observations;
 pid_t owner,thread;
 struct imortal_provider_group children;
 struct imortal_receiver_group_guardian guardian;
 struct imortal_receiver_guardian_fd fd_identity[4];
};
/* Trusted single-threaded nonroot supervisor ONLY, never an app/model API.
 * Fixed role order Node broker, principal runtime, native control. Entries and
 * two-phase prepare are compiled trusted code, never commands/env/plugins.
 * Guardian must independently verify the approved NONDELEGATED cgroup, this
 * supervisor OUTSIDE that cgroup, all three children inside, and actual kernel
 * emptiness including descendants. Boolean fixtures do not deploy that service.
 * Supervisor-only descriptors are closed before any child entry executes.
 * ANY child exit (even clean) retires peers via pidfds and requests outer group
 * retirement exactly once. Timeout/preparation failure does the same after the
 * initially empty/current group has become owned. Never stop an unowned group.
 * External whole-host containment MUST interrupt blocked parent callbacks.
 * 1 means RETIREMENT VERIFIED ONLY, never admission, signing, credential access,
 * successful trade, or a safe refund of an uncertain transaction. 0 may retain
 * unreaped handles; keep state/context/guardian fds alive and observe retirement.
 * No accepting defaults, retries of an uncertain stop or process restart.
 * This library does not install roots, launcher, cgroups or real guardian ports.
 */
int imortal_receiver_role_group_run(struct imortal_receiver_role_group *,unsigned,
 int (*const [3])(void *),int (*)(unsigned,const struct imortal_provider_child [3],void *),
 void *,const struct imortal_receiver_group_guardian *);
/* Nonblocking direct-child reap plus independent current/empty observation.
 * Bounded 8192 observations; never reissues stop, spawns or changes authority.
 * Calling from another thread/process, during callbacks, or before ownership
 * denies without discarding handles. Uninterruptible kernel tasks stay pending. */
int imortal_receiver_role_group_observe(struct imortal_receiver_role_group *);
#endif
