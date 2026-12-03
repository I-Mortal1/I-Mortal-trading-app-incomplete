#ifndef IMORTAL_CONTROL_DESCRIPTOR_V2_H
#define IMORTAL_CONTROL_DESCRIPTOR_V2_H
#include "control_bootstrap.h"
#include "control_authority_channel.h"
struct imortal_control_descriptor_v2 {
 unsigned version;
 struct imortal_receiver_result_channel existing[4]; /* FIXED FD3..6 */
 enum imortal_control_channel_kind services[2]; /* FD5/6 */
 struct imortal_control_authority_channel authority; /* FIXED FD10 */
};
/* Trusted future V2 guarded factory only; independently admitted metadata,
 * never browser/model/wire labels. Requires actual V2 metadata confinement,
 * null stdio and EXACT FD3,4,5,6,10. FD3/4 SEQPACKET/PASSCRED; FD5/6 match
 * admitted STREAM/SEQPACKET kind. FD10 dedicated nonblocking approval channel.
 * CLOEXEC/RDWR, pinned creator UID/GID/PID/device/inode, scope syntax and pairwise
 * distinct socket identities required. Reads metadata only; no messages, paths,
 * descriptor selectors, callback/keys, closes or flag changes. Two matching
 * metadata snapshots are not atomic attestation. SO_PEERCRED is creator only;
 * declared actors still require actual per-message proof/SCM credentials.
 * No peer/key/currentness/claim approval, lease, signer or production authority
 * is granted. Does NOT widen legacy inventories or implement a V2 lease/factory.
 */
int imortal_control_descriptor_v2_check(const struct imortal_control_descriptor_v2 *);
#endif
