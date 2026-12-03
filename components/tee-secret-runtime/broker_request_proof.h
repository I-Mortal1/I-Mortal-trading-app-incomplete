#ifndef I_MORTAL_BROKER_REQUEST_PROOF_H
#define I_MORTAL_BROKER_REQUEST_PROOF_H
#include "broker_request_schema.h"
#include "receiver_lease.h"

struct imortal_broker_request_proof_attempt {
    unsigned used,verified;
    struct imortal_receiver_result_attempt result;
};
/* I_Mortal dedicated already-guarded single-thread native host ONLY.
 * One attempt/process, state zeroed once and privately owned, never serialized
 * or accessible through app/model/browser/FFI. Caller supplies independently
 * admitted expected claim/profiles and compiled authenticated current-service
 * ports, NEVER wire-selected keys/callbacks/identity or Boolean approval flags.
 * Copies bounded PUBLIC frame/proof before callbacks; requires claim-bound typed
 * request, existing dual-authority+separate-result signature verification and
 * durable adoption, then independently CURRENT adoption of that exact transcript.
 * Entire composition <15 seconds; external watchdog must terminate blocked ports.
 * Any after-adoption denial leaves the nonce consumed. No reset/retry/refund.
 * A true return is point-in-time scoped proof verification ONLY, not a reusable
 * lease, signing capability, threshold signature, release authorization or TEE
 * enrollment. Do not later dispatch based on verified/exit/status bits. Actual
 * action needs fresh currentness, topology/deadline/replay and immutable writer
 * admission. This component performs NO IO/input release or private-key operation.
 */
int imortal_broker_request_proof_verify(struct imortal_broker_request_proof_attempt *,
    const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],
    const struct imortal_registry_profile *,const uint8_t *,size_t,const uint8_t *,size_t,
    const struct imortal_receiver_lease_ports *);
#endif
