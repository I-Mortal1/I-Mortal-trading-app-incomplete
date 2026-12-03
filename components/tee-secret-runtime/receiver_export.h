#ifndef IMORTAL_RECEIVER_EXPORT_H
#define IMORTAL_RECEIVER_EXPORT_H
#include "receiver_result_ipc.h"
#include "receiver_stream.h"
/* Trusted compiled adapter: atomically finalize the already-consumed original
 * nonce with this exact result transcript, then return its signed durable ACK.
 * No local latch, unsigned success, signer key or accepting fallback is valid.
 * Parent adoption is a DIFFERENT operation, performed only by the receiver.
 */
typedef int (*imortal_receiver_result_commit)(struct imortal_receiver_result_claim,
 struct imortal_registry_challenge,const uint8_t [IMORTAL_RECEIVER_BUNDLE_SIZE],
 struct imortal_registry_receipt *,void *);
struct imortal_receiver_export_ports {
 imortal_provider_clock clock;
 imortal_receiver_message_current current;
 imortal_receiver_message_consume consume;
 imortal_receiver_identity_current identity;
 imortal_receiver_result_identity parent_identity;
 imortal_registry_admission admitted;
 imortal_receiver_result_commit commit;
 void *context;
};
struct imortal_receiver_export {unsigned used,commit_attempted,committed,sent;};
/* Already-guarded dedicated native child under external pidfd watchdog ONLY.
 * FD3: CLOEXEC Unix SEQPACKET pinned to independently admitted metadata; the
 * actor must be this child. FD5/6: original idle authority/message channels.
 * Null stdio and exactly FD3/4/5/6. All ports mandatory, snapshots before calls.
 * Verify original two signatures/current identity and consume original nonce;
 * obtain and verify signed commit ACK; send exactly one 520-byte result. Parent
 * MUST independently verify all signatures/live identity and atomically adopt.
 * 1 means bytes sent, NOT parent acceptance/lease/signing. Commit/send failures
 * never refund consumption/commit. A failed commit call has UNKNOWN durable
 * outcome: commit_attempted remains set; reconcile externally, never retry or
 * infer rollback from committed==0. Retire all channels after any outcome.
 * No source paths, descriptors, environment, private keys or commands accepted.
 * Entire operation <15s, at most 1024 paced nonblocking send attempts. Callback
 * stalls require external supervision. No service or release is installed.
 */
int imortal_receiver_export_run(struct imortal_receiver_export *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_peers *,
 const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],
 const struct imortal_registry_profile *,const uint8_t *,size_t,
 const struct imortal_receiver_export_ports *);
struct imortal_receiver_export_factory {
 unsigned used,sent;
 struct imortal_receiver_stream stream;
 struct imortal_receiver_export output;
};
/* Pre-guard dedicated child entry for the actual challenge -> receipt -> signed
 * result path. Performs native peer preflight, irreversible guard initialization,
 * bounded challenge/receipt transport and export; no success flag from the old
 * factory is used. FD6 SO_PASSCRED must already be enabled. Exact FD3/4/5/6.
 * Outer supervisor MUST enforce the whole child deadline and reap it. 1 means
 * bytes sent only, never parent authority. All channels single-attempt/retired.
 */
int imortal_receiver_export_factory_run(struct imortal_receiver_export_factory *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_peers *,
 const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],
 const struct imortal_registry_profile *,const struct imortal_receiver_export_ports *);
#endif
