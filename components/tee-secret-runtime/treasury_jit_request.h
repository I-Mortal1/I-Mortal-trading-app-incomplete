#ifndef I_MORTAL_TREASURY_JIT_REQUEST_H
#define I_MORTAL_TREASURY_JIT_REQUEST_H
#include <stddef.h>
#include <stdint.h>
/* I_Mortal public scope codec ONLY. Successful parsing is never admission.
 * Trusted native factory independently resolves all fields; no key, callback,
 * endpoint, credential, caller grant or signing capability is carried here.
 * Identity fields are field-domain-separated label hashes; key_version is the
 * hash of the independently enrolled immutable provider reference, not a key.
 * Exact role IDs are pinned in treasury_jit_native_wire.py. Never reuse this
 * frame as a signed approval or substitute it for current revocation/consent,
 * durable one-use reservation, hardware provenance or native JIT issuance. */
#define I_MORTAL_JIT_REQUEST_SIZE 392
#define I_MORTAL_JIT_REQUEST_BINDINGS 11
enum i_mortal_jit_role {
 I_MORTAL_JIT_MANUAL_WALLET=1, I_MORTAL_JIT_AGENT_TRADE=2,
 I_MORTAL_JIT_DEVICE_APPROVAL=3, I_MORTAL_JIT_ACCOUNT_AUTHENTICATION=4,
 I_MORTAL_JIT_DEVICE_LINKING=5, I_MORTAL_JIT_RECOVERY=6,
 I_MORTAL_JIT_SHARED_CUSTODY=7, I_MORTAL_JIT_ROOT_AUTHORITY=8,
 I_MORTAL_JIT_RELEASE_APPROVAL=9, I_MORTAL_JIT_CHECKPOINT=10,
 I_MORTAL_JIT_TRANSPORT_IDENTITY=11
};
struct i_mortal_jit_request {
 uint32_t role;
 uint64_t authority_epoch,issued_at,expiry;
 /* tenant,account,device,session,provider,network,audience,key_version,
  * exact_operation_digest,consent,nonce, in that exact order. */
 unsigned char bindings[I_MORTAL_JIT_REQUEST_BINDINGS][32];
};
/* Encode/decode input and output ranges must be disjoint and non-wrapping.
 * Rejected overlap leaves storage unchanged. Ordinary disjoint invalid inputs
 * retain zero-output denial. Caller owns valid, stable accessible storage. */
int i_mortal_jit_request_encode(const struct i_mortal_jit_request *,uint64_t,
 unsigned char [I_MORTAL_JIT_REQUEST_SIZE]);
int i_mortal_jit_request_decode(const unsigned char *,size_t,uint64_t,
 struct i_mortal_jit_request *);
/* Pure comparison ONLY. Expected scope MUST be resolved independently by the
 * trusted native factory, never copied from this request or caller approval.
 * This does not authenticate either value, consume a nonce or authorize signing.
 * Both scopes must be current, valid and exactly equal including time limits. */
int i_mortal_jit_request_same_scope(const struct i_mortal_jit_request *,
 const struct i_mortal_jit_request *,uint64_t);
#endif
