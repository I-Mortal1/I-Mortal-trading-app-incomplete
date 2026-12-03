#ifndef IMORTAL_RECEIVER_EXCHANGE_H
#define IMORTAL_RECEIVER_EXCHANGE_H
#include "receiver_stream.h"
#define IMORTAL_RECEIVER_CHALLENGE_SIZE 664
struct imortal_receiver_exchange {
 unsigned used,phase,verified,sent,steps,observed;
 uint64_t last_authority;
 struct imortal_receiver_stream stream;
 struct imortal_receiver_bundle_attempt attempt;
 struct imortal_provider_authority authorities[2];
 imortal_provider_clock clock;
 imortal_receiver_message_current current;
 imortal_receiver_message_consume consume;
 imortal_receiver_identity_current identity;
 void *context;
 uint8_t packet[IMORTAL_RECEIVER_CHALLENGE_SIZE];
};
/* Pure public codec, never admission. IMMC0001[8], canonical public message[280],
 * two IMPAQ001 requests[188]. All integers big-endian; no keys or identity are
 * learned from the wire. Profiles MUST be independently enrolled native policy.
 * Output zero on failure. Private keys/credentials/model text are never encoded.
 */
int imortal_receiver_challenge_encode(const struct imortal_provider_authority [2],
 const struct imortal_receiver_message *,uint8_t [IMORTAL_RECEIVER_CHALLENGE_SIZE]);
/* Already-guarded, exclusively owned native sidecar, not Node/model/plugin API.
 * Zero-init once. Mandatory compiled trusted ports and admitted native context.
 * Begin checks identity/current authority before publishing any bytes. Snapshot
 * profiles/message/ports; all authority services and durable nonce stay external.
 * Native watchdog MUST interrupt blocked callbacks. No accepting defaults.
 */
int imortal_receiver_exchange_begin(struct imortal_receiver_exchange *,
 const struct imortal_receiver_peers *,const struct imortal_provider_authority [2],
 const struct imortal_receiver_message *,imortal_provider_clock,
 imortal_receiver_message_current,imortal_receiver_message_consume,
 imortal_receiver_identity_current,void *);
/* One nonblocking send OR receive step; at most 1024 calls and <15 monotonic
 * seconds across send/receive/verification/callbacks. 0 pending, -1 terminal deny,
 * 1 verified message admission ONLY. Does not mint handles, sign transactions,
 * release keys or credentials. Partial/failed challenges are terminal: supervisor
 * must retire the connection, never retry or reuse a local latch as durable replay
 * protection. No caller-supplied endpoints, flags, descriptors or environment.
 */
int imortal_receiver_exchange_step(struct imortal_receiver_exchange *);
#endif
