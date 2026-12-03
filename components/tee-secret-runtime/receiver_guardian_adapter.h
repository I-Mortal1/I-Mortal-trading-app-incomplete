#ifndef IMORTAL_RECEIVER_GUARDIAN_ADAPTER_H
#define IMORTAL_RECEIVER_GUARDIAN_ADAPTER_H
#include "receiver_role_group.h"
#include "receiver_cgroup_binding.h"
struct imortal_receiver_guardian_adapter {
 unsigned used,busy,owned,membership_attempted,stop_attempted;
 pid_t owner,thread;
 int directory_fd;
 struct imortal_receiver_cgroup_pin pin;
 struct imortal_receiver_group_guardian authority;
 struct imortal_receiver_guardian_fd identity[4];
};
/* Zero-initialize once. Trusted nonroot single-threaded supervisor only.
 * authority.current/contains/stop are independently authenticated external ports,
 * NEVER app callbacks or accepting fixtures. authority.empty MUST be NULL: the
 * adapter supplies only actual directory-bound kernel observation. Upstream
 * descriptors (1..3, CLOEXEC) plus directory FD become supervisor-only inventory.
 * State/context/FDs must remain exclusively owned until lifecycle reconciliation.
 * Initialization does not claim group ownership. Only a fresh authorized empty
 * observation does. Cleanup remains usable after revocation of normal authority;
 * uncertain stop is burned once, never retried. No local discovered pin or
 * callback success establishes independent enrollment or production acceptance.
 * Blocking external callbacks require separate whole-host interruption.
 * State and output must be disjoint from each other and both input objects.
 * Null/overlapping storage is rejected before any write or authority callback;
 * rejection does not consume state or clear output. After normal nonaliasing
 * initialization begins, failure leaves output invalid and state consumed.
 * Entry wrappers never issue commands or sign.
 */
int imortal_receiver_guardian_adapter_init(struct imortal_receiver_guardian_adapter *,
 const struct imortal_receiver_group_guardian *,int,
 const struct imortal_receiver_cgroup_pin *,struct imortal_receiver_group_guardian *);
#endif
