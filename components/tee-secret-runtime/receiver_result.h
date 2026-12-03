#ifndef IMORTAL_RECEIVER_RESULT_H
#define IMORTAL_RECEIVER_RESULT_H
#include "receiver_bundle.h"
#include "registry_receipt.h"
#define IMORTAL_RECEIVER_RESULT_SIZE 520
struct imortal_receiver_result_claim {
 uint64_t started_at;
 uint8_t parent_nonce[32],channel_binding[32];
 struct imortal_receiver_message message;
};
struct imortal_receiver_result_attempt {unsigned used,verified;};
typedef int (*imortal_receiver_result_identity)(struct imortal_receiver_result_claim,void *);
/* Must independently atomically adopt the existing committed original nonce
 * exactly once, binding the parent challenge/channel and full transcript. NOT
 * another consumption of the already-consumed child nonce, nor a local latch.
 */
typedef int (*imortal_receiver_result_adopt)(struct imortal_receiver_result_claim,
 struct imortal_registry_challenge,uint64_t,void *);
/* Public transcript construction only. Does not attest runtime or sign/approve.
 * Parent nonce/channel MUST be independently admitted native inputs, not claims
 * learned from the result. Nonce must be fresh and distinct from message nonce.
 */
int imortal_receiver_result_challenge(const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const uint8_t *,size_t,
 struct imortal_registry_challenge *);
int imortal_receiver_result_encode(const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const uint8_t *,size_t,
 const struct imortal_registry_receipt *,uint8_t [IMORTAL_RECEIVER_RESULT_SIZE]);
/* Guarded single-threaded result verifier, never Node/model/plugin embedding.
 * Verifies both original authority signatures and independently signed durable
 * commit ACK using a separately enrolled result-finalization public profile.
 * Existing checkpoint receipt signature format is reused with a result-specific
 * transcript domain; never implicitly reuse a checkpoint key as an approved
 * result signer. Reject same signing key across result/approval roles.
 * Mandatory identity port resolves ACTUAL parent channel/account/session/frame;
 * mandatory live key admission, current authority, clock and durable adoption.
 * Child exit/status/shared flags are NOT inputs. One attempt; no accepting store
 * or signer. After-adoption failures do not refund the adopted nonce.
 * <15s software bound; external watchdog MUST interrupt blocked callbacks.
 * Returns proof verification only, NOT a peer lease, key release or signing.
 */
int imortal_receiver_result_verify(struct imortal_receiver_result_attempt *,
 const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],
 const struct imortal_registry_profile *,const uint8_t *,size_t,
 imortal_provider_clock,imortal_receiver_message_current,imortal_registry_admission,
 imortal_receiver_result_identity,imortal_receiver_result_adopt,void *);
#endif
