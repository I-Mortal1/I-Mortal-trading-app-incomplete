#ifndef IMORTAL_RECEIVER_ROOT_POLICY_H
#define IMORTAL_RECEIVER_ROOT_POLICY_H
#include <stdint.h>
enum {IMORTAL_ROOT_NODE=1,IMORTAL_ROOT_PRINCIPAL=2};
struct imortal_receiver_root_policy {
 uint64_t root_device,root_inode;
 uint64_t namespace_inode[6]; /* mnt,net,pid,user,ipc,uts */
 unsigned uid,gid,role;
};
/* Trusted pre-exec check only, no enrollment or app/model API. Caller supplies
 * independently approved current root/namespace identities; local discovery is
 * NOT approval. Requires readonly root/runtime mounts, closed root directory
 * names, real proc/nsfs, nonroot matching real/effective/saved UID/GID, no extra
 * supplementary groups (empty or primary GID only), no known capability bits and
 * NoNewPrivs. No paths/env/commands supplied, no writes, mounting or privilege.
 * Does not hash the image, prove immutable backing, validate descriptor inventory
 * or peer/channel identity, install seccomp, deny later namespace creation or
 * accept the service. Those require measured factory/host enforcement.
 */
int imortal_receiver_root_policy_check(const struct imortal_receiver_root_policy *);
/* Node-only composition with existing sealed executable/bootstrap FD loader.
 * Success replaces process. Principal/native-control executable hosts pending.
 * No callback, credentials, key/signing operation or default root is created. */
int imortal_receiver_isolated_node_exec(const struct imortal_receiver_root_policy *,const uint8_t [32],const uint8_t [32]);
#endif
