#ifndef I_MORTAL_BROKER_ACTION_BINDING_H
#define I_MORTAL_BROKER_ACTION_BINDING_H
#include "broker_atomic_writer.h"
/* I_Mortal public reservation correlation ONLY: no authorization or transport.
 * Factory supplies independently admitted exact claim, parent pipe and current
 * policy epoch. Never derive trusted identity/epoch from an untrusted request.
 * Replay key is account+request ID under a dedicated action domain: changing
 * session, frame, nonce, epoch or endpoint cannot obtain a new key for that ID.
 * Scope binds every explicit message field, exact pipe tuple and policy epoch.
 * Encodes integers big-endian, never native structs/padding or pointer values.
 * Outputs are PUBLIC digests, not credentials, signing keys, capabilities or
 * proof of current policy. Only an independently authenticated durable service
 * can authorize/reserve, ordering revocation and recording the exact scope.
 * Does not reuse the proof-adoption nonce or existing FD12 replay protocol.
 * Stable caller-owned input, disjoint 32-byte outputs; outputs unchanged on deny.
 * Not deployed; all five native/device/browser and service acceptance pending.
 */
int imortal_broker_action_binding(const struct imortal_receiver_message *,
    const struct imortal_broker_writer_pipe *,const uint8_t [32],uint8_t [32],uint8_t [32]);
#endif
