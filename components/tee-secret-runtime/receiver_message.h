#ifndef IMORTAL_RECEIVER_MESSAGE_H
#define IMORTAL_RECEIVER_MESSAGE_H
#include "provider_admission.h"
struct imortal_receiver_message {
 uint64_t started_at;
 uint8_t workload[32],peer_digest[32],account[32],session[32],frame_sha256[32];
 uint8_t request_id[16],nonce[32],role_bindings[2][32];
};
struct imortal_receiver_message_attempt {unsigned used,verified;};
typedef int (*imortal_receiver_message_current)(struct imortal_provider_authority,
 struct imortal_receiver_message,void *);
typedef int (*imortal_receiver_message_consume)(struct imortal_receiver_message,uint64_t,void *);
/* Public request encoding only, not authorization. Message fields MUST come
 * from the independently admitted native factory and exact frame bytes, never
 * client-supplied identity claims. Account/session are authoritative bindings.
 * Nonce originates at approved challenge authority; no accepting defaults.
 */
int imortal_receiver_message_requests(const struct imortal_receiver_message *,struct imortal_provider_request [2]);
/* Guarded single-threaded native sidecar, not Node/model/plugin embedding.
 * Approved receiver-purpose public profiles are independent factory inputs.
 * Fixed provider roles registry/record-release both approve this MESSAGE digest;
 * startup proofs cannot substitute. Current ports receive the full bound public
 * message; durable consume must atomically burn its shared nonce once for both
 * roles. One-attempt latch is not a durable replay store. Mandatory supervisor
 * interrupts blocked callbacks; monotonic/authority clocks bound 15s approval.
 * Returns verification only: no peer handle, credentials, signing or key release.
 * Never cast wire bytes to structs; frame decoding/native factory still pending.
 */
int imortal_receiver_message_verify(struct imortal_receiver_message_attempt *,
 const struct imortal_provider_authority [2],const struct imortal_receiver_message *,
 const struct imortal_provider_receipt [2],imortal_provider_clock,
 imortal_receiver_message_current,imortal_receiver_message_consume,void *);
#endif
