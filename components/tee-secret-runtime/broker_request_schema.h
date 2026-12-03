#ifndef I_MORTAL_BROKER_REQUEST_SCHEMA_H
#define I_MORTAL_BROKER_REQUEST_SCHEMA_H
#include "broker_request_frame.h"
#include "receiver_message.h"
/* I_Mortal native PUBLIC market-request schema candidate, not authorization.
 * Same flat five-string canonical JSON subset as market_request.py: all field
 * orders allowed, each field exactly once, no whitespace/escapes/extra members.
 * protocol/operation exact; request_id32 lowercase hex; catalog_id1..64 lowercase
 * ASCII ID; page_token empty or1..128 ASCII opaque-reference characters.
 * Reference values are data, never instructions, URLs, policy or account proof.
 * No JSON expressions, nesting, numbers, booleans, null, Unicode or free-form text.
 * Canonical supported values never require JSON escapes; equivalent escaped
 * ASCII is noncanonical and must deny just as the existing Python parser does.
 * Input must be caller-owned immutable public bytes, never secrets/shared model
 * memory. Neither function performs IO, dispatch, lookup, replay or signing.
 * Combined frame+schema check still requires independently current native claim,
 * peer/account/session/epoch/catalog/page ownership, replay burn, deadline and
 * exact atomic pipe writer before ANY protected action. No deployed wiring.
 */
int imortal_broker_request_schema_check(const uint8_t *,size_t);
int imortal_broker_typed_request_frame_check(const uint8_t *,size_t,const uint8_t [32]);
/* Exact public correlation matcher only. The expected native message MUST be
 * independently admitted and current, never built from this wire by the caller.
 * Binds whole-frame SHA256 AND payload request_id to message fields, rejecting
 * zero native request IDs. Does NOT verify message signatures/nonce/epoch/trust,
 * resolve catalog/page ownership, consume replay state or grant input release.
 * Standalone schema APIs remain non-authoritative; factory must use this binding
 * plus independent authority/currentness at the actual protected-action boundary.
 */
int imortal_broker_claimed_request_frame_check(const uint8_t *,size_t,
                                             const struct imortal_receiver_message *);
#endif
