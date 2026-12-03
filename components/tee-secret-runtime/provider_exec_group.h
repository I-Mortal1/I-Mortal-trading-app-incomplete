#ifndef IMORTAL_PROVIDER_EXEC_GROUP_H
#define IMORTAL_PROVIDER_EXEC_GROUP_H
#include "provider_group.h"
#include <stdint.h>
struct imortal_provider_executable {
    int executable;
    uint8_t approved_sha256[32];
    unsigned application_count;
    int application_fds[4];
};
/* Dedicated native supervisor, not a model/plugin/HTTP input API. All three
 * executable hashes must already be independently approved measured policy.
 * Fixed registry, record-release, admission ordering. Input is snapshotted before
 * spawning; preparation cannot change the selected executable hashes/inventory.
 * Child closes declared other-role handles then invokes the sealed ELF loader.
 * Other unexpected handles DENY. No implicit descriptor remapping or environment.
 * Caller owns all supplied descriptors. Phase 1 must not close/reuse them; phase
 * 2 may close the parent's copies after all children exist. Preparation remains
 * mandatory, compiled trusted code and nonblocking. Existing group retirement
 * ownership/one-attempt/deadline rules apply. Clean exit is NOT authorization.
 * Not a service host, approval adapter, dependency image or post-exec sandbox.
 */
int imortal_provider_exec_group(struct imortal_provider_group *,unsigned,
    const struct imortal_provider_executable [3],
    int (*prepare)(unsigned,const struct imortal_provider_child [3],void *),void *);
#endif
