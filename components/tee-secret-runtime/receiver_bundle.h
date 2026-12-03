#ifndef IMORTAL_RECEIVER_BUNDLE_H
#define IMORTAL_RECEIVER_BUNDLE_H
#include "receiver_operation.h"
#include <stddef.h>
#define IMORTAL_RECEIVER_BUNDLE_SIZE 264
struct imortal_receiver_bundle_attempt {
 unsigned used,verified;
 struct imortal_receiver_operation operation;
};
/* Pure bounded decoder; output is PARSED, UNVERIFIED and zeroed on failure.
 * Exact bytes: IMMR0001[8], expected role request digests[2][32], two IMPA0001
 * records[96] in role 1/2 order. Integers big-endian. No keys/profiles/identity
 * learned from bytes; canonical typed context supplied by admitted native factory.
 * No socket I/O, cast-to-struct, allocation, signatures, credentials or activation.
 */
int imortal_receiver_bundle_decode(const struct imortal_receiver_message *,
 const uint8_t *,size_t,struct imortal_provider_receipt [2]);
/* Guarded native operation only, never app/model/HTTP tool. Every attempt burns
 * state. Decode must be followed by the existing kernel/identity/signature/current
 * authority/durable nonce operation. Authenticated framing/transport, independently
 * enrolled profiles, real identity adapters and bounded supervision remain required.
 * This does not mint handles, release keys, sign or accept production deployment.
 */
int imortal_receiver_bundle_operation(struct imortal_receiver_bundle_attempt *,
 const struct imortal_receiver_peers *,const struct imortal_provider_authority [2],
 const struct imortal_receiver_message *,const uint8_t *,size_t,
 imortal_provider_clock,imortal_receiver_message_current,
 imortal_receiver_message_consume,imortal_receiver_identity_current,void *);
#endif
