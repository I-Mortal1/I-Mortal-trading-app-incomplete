#ifndef IMORTAL_CONTROL_AUTHORITY_CHANNEL_H
#define IMORTAL_CONTROL_AUTHORITY_CHANNEL_H
#include <stdint.h>
struct imortal_control_authority_channel {
 unsigned version,role,timeout_ms,creator_pid,creator_uid,creator_gid;
 uint64_t device,inode;unsigned char scope_binding[32];
};
/* Trusted future V2 pre-guard factory ONLY; fixed FD10, no caller descriptor,
 * path, endpoint, callback, shell/env/key/file API. Version2/role1 means dedicated
 * control-host-approval channel; never a registry/release/bootstrap substitute.
 * Requires independently supplied socket identity/creator/scope, nonroot main
 * thread/NoNewPrivs/zero active caps, connected Unix SEQPACKET/PASSCRED, CLOEXEC,
 * NONBLOCK and exact250..5000ms send/receive timeouts. Does not change flags,
 * read messages, close/duplicate FD10 or grant authority. Two matching snapshots
 * are NOT atomic evidence. SO_PEERCRED identifies CREATOR, never actual writer.
 * SCM_CREDENTIALS writer checks, signed request-bound decisions, currentness,
 * durable nonce burning, immutable image and external guardian remain required.
 * Legacy exec/startup/guarded factories do NOT accept FD10. This preflight does
 * not widen those inventories or implement a V2 host/transport/production adapter.
 */
int imortal_control_authority_channel_check(const struct imortal_control_authority_channel *);
#endif
