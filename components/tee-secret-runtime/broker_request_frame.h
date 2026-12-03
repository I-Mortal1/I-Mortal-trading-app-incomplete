#ifndef I_MORTAL_BROKER_REQUEST_FRAME_H
#define I_MORTAL_BROKER_REQUEST_FRAME_H
#include <stddef.h>
#include <stdint.h>
#define I_MORTAL_BROKER_FRAME_HEADER 44U
#define I_MORTAL_BROKER_FRAME_PAYLOAD_MAX 2048U
#define I_MORTAL_BROKER_FRAME_MAX 2092U

/* I_Mortal native broker request framing candidate, NOT authority or dispatch.
 * Exact public frame: IMBK0001[8], big-endian payload length[4], SHA256(payload)
 * [32], canonical public market request bytes[1..2048]. No trailing/pipelined
 * frame allowed. expected_frame_sha256 hashes the ENTIRE frame, and must originate
 * in independently admitted current claim.message.frame_sha256, never this wire.
 * Only caller-owned immutable public bytes, never credentials/keys or agent-owned
 * shared mutable memory. A true return authenticates NO sender, claim or policy.
 * Complete typed JSON validation, peer/account/epoch binding, durable replay burn,
 * current authority, pipe topology/lifecycle and deadline checks remain mandatory.
 * No I/O, input release, callback, signer, capability, token or fallback is supplied.
 * Future native writer must retain immutable ownership and transmit the same
 * verified bytes in one nonblocking write within actual kernel PIPE_BUF; failed
 * or uncertain writes must not be retried/refunded without reconciliation.
 * This new internal framing is not deployed or exposed to clients/model APIs.
 */
int imortal_broker_request_frame_check(const uint8_t *,size_t,const uint8_t [32]);
#endif
