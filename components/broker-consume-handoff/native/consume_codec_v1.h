/* I_Mortal unregistered public C codec candidate. No transport or authorization. */
#ifndef I_MORTAL_CONSUME_CODEC_V1_H
#define I_MORTAL_CONSUME_CODEC_V1_H
#include <stddef.h>
#include <stdint.h>
#define I_MORTAL_CONSUME_FRAME_BYTES 224
struct I_Mortal_consume_request_v1 {
 uint64_t epoch,started,expires;
 uint8_t authority_namespace[32],reservation_key[32],claim_digest[32],challenge[32],consumer_binding[32];
};
/* Valid stable buffers required. Mutable outputs must be disjoint from inputs.
 * Aliases deny without mutation; otherwise invalid inputs clear valid outputs.
 * All digests are PUBLIC context, never private execution keys. UTC bounds are
 * syntax, not freshness. Return1 is codec validity ONLY, never authorization.
 * No native role/ABI/FD, app FFI, signer, storage or lifecycle is registered. */
int I_Mortal_consume_request_v1_encode(uint8_t [224],const struct I_Mortal_consume_request_v1 *);
int I_Mortal_consume_request_v1_match(const struct I_Mortal_consume_request_v1 *,const uint8_t *,size_t);
int I_Mortal_consume_unsigned_report_v1_parse(uint32_t *,const struct I_Mortal_consume_request_v1 *,const uint8_t *,size_t);
/* Fixed compiled PUBLIC hash port; deliberately no implementation or accepting
 * default in this library. Must compute SHA256(exact224). No caller callback,
 * provider/endpoint/key selection. Link failure without a provider is required.
 * A hash match authenticates neither peer nor durable outcome. */
int I_Mortal_consume_request_sha256_v1(uint8_t [32],const uint8_t [224]);
#endif
