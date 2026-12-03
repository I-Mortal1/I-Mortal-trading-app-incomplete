#ifndef IMORTAL_PROVIDER_GROUP_H
#define IMORTAL_PROVIDER_GROUP_H
#include "provider_spawn.h"
#include "provider_watchdog.h"
enum imortal_provider_group_phase {IMORTAL_PROVIDER_PEERS_KNOWN=1,IMORTAL_PROVIDER_ALL_CHILDREN_KNOWN=2};
struct imortal_provider_group {
    unsigned used,completed;
    struct imortal_provider_child children[3];
    struct imortal_provider_retirement retirement[3];
};
/* Dedicated single-threaded nonroot native supervisor, not Go/JVM embedding.
 * Fixed role order: provider registry, provider record-release, admission child.
 * State must be zero-initialized once; attempts burn it. Entries and prepare are
 * trusted compiled code, never commands/model input/plugins. Prepare is mandatory
 * and nonblocking: phase 1 runs with two blocked provider PIDs before cloning the
 * admission child; phase 2 has all three PIDs, then the watchdog arms before ANY
 * release. Public peer metadata may use predeclared bootstrap channels. No secret
 * input, enrollment, approval/default, key release or signing worker is supplied.
 * Children close known inherited sibling pidfd/bootstrap handles before entry;
 * they must still establish exact approved application inventory/sandbox/guard.
 * Every entry must return exactly 1 for a clean lifecycle exit. Completion NEVER
 * establishes admission authority. On failure retire all owned children; retain
 * unreaped handles and supervise them until reaped. Reaped handles close here.
 * Blocking preparation needs external whole-host containment. Uninterruptible
 * kernel tasks cannot be promised immediately retired. No fork/pidfd fallback.
 */
int imortal_provider_group_supervise(struct imortal_provider_group *,unsigned timeout_ms,
    int (*const entries[3])(void *),
    int (*prepare)(unsigned,const struct imortal_provider_child [3],void *),void *);
#endif
