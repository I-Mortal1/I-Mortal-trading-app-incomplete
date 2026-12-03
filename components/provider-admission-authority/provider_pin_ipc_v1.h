#ifndef IMORTAL_PROVIDER_PIN_IPC_V1_H
#define IMORTAL_PROVIDER_PIN_IPC_V1_H
#include "provider_pin_approval_v1.h"
struct imortal_provider_pin_channel_v1 {
 uint64_t device,inode,cookie;
 uint32_t peer_pid,peer_uid,peer_gid;
 uint8_t enrollment[32];
};
typedef int (*imortal_provider_pin_channel_current_v1)(struct imortal_provider_pin_channel_v1,struct imortal_admission_capsule_pin_v1,void *);
/* I_Mortal PUBLIC response codec, not an approval implementation. Only the
 * guarded broker's verified pin result may be supplied; never echo a request as
 * approval. Request248: IMPPQ001, nonce32, filedev8/inode8, capsule192.
 * Reply80: IMPPR001, same nonce32, domain-separated request SHA256, approved
 * u32=1, reserved4 zero. Canonical big-endian; buffers stable/disjoint.
 */
int imortal_provider_pin_reply_encode_v1(const uint8_t *,size_t,const struct imortal_admission_capsule_pin_v1 *,uint8_t [80]);
/* I_Mortal guarded broker proof-to-reply adapter, PUBLIC buffers only.
 * Snapshot exact request before callbacks; verify both independent receipts and
 * atomic nonce consumption before encoding any approval. One attempt, active
 * guard and original deadline required by the unchanged verifier. No listener,
 * peer admission, credential loader or authority enrollment is supplied here.
 * Stable disjoint output; denial zeroes valid output, reuse touches nothing.
 */
int imortal_provider_pin_approve_reply_once_v1(const uint8_t *,size_t,const struct imortal_provider_pin_profile_v1 *,const struct imortal_provider_request [2],const struct imortal_provider_receipt [2],imortal_provider_clock,imortal_provider_current,imortal_provider_consume,void *,uint8_t [80]);
/* I_Mortal guarded fixed-FD5 responder, trusted native worker only.
 * Independently admitted exact pin/profile/channel/proofs; no self-enrollment.
 * Exact descriptor inventory {5}, null stdio, active unchanged guard. One
 * nonblocking receive of an already queued request and at most one send, within
 * original pin deadline; no poll, retries, listener or socket/path/key creation.
 * Require actual kernel writer credentials as well as pinned socket ownership.
 * Mandatory channel-current checks before/after receive and proof/send; consume
 * uncertainty or failure after sending requires retirement, never retry/refund.
 * Borrows FD5; received descriptor rights are rejected and closed once. Caller
 * provides external supervision and retires worker on every outcome.
 */
int imortal_provider_pin_respond_once_v1(const struct imortal_provider_pin_profile_v1 *,const struct imortal_admission_capsule_pin_v1 *,const struct imortal_provider_pin_channel_v1 *,const struct imortal_provider_request [2],const struct imortal_provider_receipt [2],imortal_provider_pin_channel_current_v1,imortal_provider_clock,imortal_provider_current,imortal_provider_consume,void *);
/* I_Mortal PRE-GUARD trusted native authorizer only, never app/model/FFI.
 * Borrows fixed FD5 UNIX SEQPACKET: independently enrolled nonblocking/CLOEXEC,
 * PASSCRED, exact socket identity/cookie and kernel peer PID/UID/GID. Actual
 * writer credentials must match; ancillary FDs are denied/closed if received.
 * Host is nonroot/capability-free/sole main thread, stdio null, exact FD3/4/5.
 * Mandatory currentness must independently verify broker/runtime/key-purpose
 * admission, actual channel ownership and revocation; labels alone do not.
 * One kernel-generated nonce, at most one send and recv, original capsule
 * deadline only, no retries or key/path/env/socket creation. No entropy fallback.
 * Valid first-attempt output zero on denial. Received FDs are owned and closed
 * once; borrowed FD3/4/5 are NEVER closed. The trusted connector MUST close its
 * own FD5 before returning to host; unchanged native receiver inventory rejects
 * a leftover FD5. No connector, broker service, IPC-to-proof adapter or TLS
 * factory is installed here. External containment must bound stalled ports.
 * Success is authenticated public broker reply, not wallet signing authority.
 */
int imortal_provider_pin_exchange_once_v1(const struct imortal_provider_pin_profile_v1 *,const struct imortal_admission_capsule_pin_v1 *,const struct imortal_provider_pin_channel_v1 *,imortal_provider_pin_channel_current_v1,void *,struct imortal_admission_capsule_pin_v1 *);
/* I_Mortal trusted pre-guard FD5 ownership handoff. Caller transfers ownership
 * only of the exact independently admitted device/inode/SO_COOKIE socket.
 * Runs the unchanged one-shot exchange, closes that owned FD5 once on success
 * or denial, and rechecks exact mapped {3,4} state before returning approval.
 * Unrecognized initial FD5 remains untouched; output zero and caller must retire.
 * Replacement/uncertain identity or close after ownership acceptance exits126,
 * without closing a substituted handle or retrying close. Kernel signal mask
 * blocks handlers across identity/close; block/restore failure exits126. The
 * prior mask is restored before mapped-state readback. Reuse touches nothing.
 * FD3/4 remain borrowed. No connector/socket creation, listener, enrollment,
 * key loader or host installation. Never expose as app/model/FFI capability.
 * External supervisor/worker retirement required on every outcome.
 */
int imortal_provider_pin_owned_exchange_once_v1(const struct imortal_provider_pin_profile_v1 *,const struct imortal_admission_capsule_pin_v1 *,const struct imortal_provider_pin_channel_v1 *,imortal_provider_pin_channel_current_v1,void *,struct imortal_admission_capsule_pin_v1 *);
/* I_Mortal scoped host authorize callback adapter. Native measured opener ONLY:
 * creates/adopts its sole admitted FD5 during the callback and returns its public
 * identity, no app/model/FFI or endpoint/path selector. Native currentness must
 * independently enroll ownership/runtime/revocation; observation is not trust. */
typedef int (*imortal_provider_pin_open_v1)(struct imortal_admission_capsule_pin_v1,void *,struct imortal_provider_pin_channel_v1 *);
struct imortal_provider_pin_authorizer_v1 {
 struct imortal_provider_pin_profile_v1 profile;
 imortal_provider_pin_open_v1 open_channel;
 imortal_provider_pin_channel_current_v1 channel_current;
 void *context;
};
/* Signature matches the native host authorize_pin port. Opaque context is a
 * stable independently admitted authorizer config, never a Python/app pointer.
 * Starts/ends exact {3,4}. One opener call, no retries, owned FD5 exchange/cleanup.
 * Leftover/unrecognized FD5 or invalid inventory after the opener is terminal126.
 * Borrowed FD3/4 remain untouched. External supervisor/retirement still required.
 * No production opener, endpoint enrollment or host installation supplied. */
int imortal_provider_pin_authorize_scoped_once_v1(struct imortal_admission_capsule_pin_v1,void *,struct imortal_admission_capsule_pin_v1 *);
#endif
