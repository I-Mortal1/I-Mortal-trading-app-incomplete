#ifndef I_MORTAL_PROTECTED_STORAGE_NATIVE_H
#define I_MORTAL_PROTECTED_STORAGE_NATIVE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* UNSELECTED DECLARATIONS ONLY. No implementation, trusted Boolean, software
 * key fallback or acceptance stub. Opaque contexts are issued solely by the
 * independently enrolled native supervisor; app-supplied wire is untrusted. */
typedef struct I_MortalStorageAdmittedPeer I_MortalStorageAdmittedPeer;
typedef struct I_MortalStorageProtectedBackend I_MortalStorageProtectedBackend;
typedef struct I_MortalStoragePublicReply I_MortalStoragePublicReply;
struct I_Mortal_admitted_native_context;
struct I_Mortal_native_attachment;
typedef struct I_MortalStorageOperationAdmission I_MortalStorageOperationAdmission;
typedef enum {
 I_MORTAL_STORAGE_PEER_DENIED=0,
 I_MORTAL_STORAGE_PEER_ADMITTED=1,
 I_MORTAL_STORAGE_PEER_RETIRED=2,
 I_MORTAL_STORAGE_PEER_RETIREMENT_UNCERTAIN=3
} I_MortalStoragePeerOutcome;
/* Native supervisor only. All input contexts originate from independently
 * admitted implementations; none is a wire DTO, app object or caller Boolean.
 * Fresh output slot must be null. ADMITTED transfers one exclusively owned
 * peer; any partial capture/uncertain cleanup returns RETIREMENT_UNCERTAIN and
 * retains scoped quarantine ownership. Never overwrite an occupied slot.
 * Actual attachment image/OS/network/IMDS facts, channel epoch, independent
 * operation policy/device/session/currentness and replay reservation must all
 * be checked before the peer can be used. No fallback implementation exists. */
I_MortalStoragePeerOutcome I_Mortal_storage_peer_from_attachment(
 const struct I_Mortal_admitted_native_context *context,
 struct I_Mortal_native_attachment *attachment,
 const I_MortalStorageOperationAdmission *operation,
 I_MortalStorageAdmittedPeer **owned_peer);
typedef enum {
 I_MORTAL_STORAGE_DENIED=0,
 I_MORTAL_STORAGE_PUBLIC_REPLY=1,
 I_MORTAL_STORAGE_UNCERTAIN=2
} I_MortalStorageOutcome;
/* Decode closed public schema, bind exact current peer/epoch/authorization,
 * reserve one-use replay state, independently authorize action, execute in
 * protected backend, recheck currentness, require committed readback, then
 * return bounded typed public data. Failure never releases secret bytes.
 * Implementations must retain uncertain operation state; no automatic retry. */
I_MortalStorageOutcome I_Mortal_storage_exchange(
 const I_MortalStorageAdmittedPeer *peer,
 I_MortalStorageProtectedBackend *backend,
 const uint8_t *untrusted_public_wire, size_t wire_length,
 I_MortalStoragePublicReply **public_reply);
/* Copies already validated PUBLIC result wire only. No key/credential API. */
int I_Mortal_storage_public_reply_copy(
 const I_MortalStoragePublicReply *reply,
 uint8_t *public_output, size_t capacity, size_t *written);
void I_Mortal_storage_public_reply_release(I_MortalStoragePublicReply *reply);
/* Single native owner; reject foreign/reentrant/stale use and copied slots.
 * Retire remains available after expiry/revocation. RETIRED requires independent
 * durable scope retirement, no in-flight exchange/borrowers, and confirmed
 * owned-channel cleanup; only then consume the object and clear *owned_peer.
 * Failure/uncertainty leaves ownership and quarantine retained, never a false
 * successful close or numeric-handle retry. Independent guardian reconciliation
 * must not depend on model/provider availability or current consent.
 * Retirement cannot erase already committed effects/broadcast transactions. */
I_MortalStoragePeerOutcome I_Mortal_storage_retire_peer(
 I_MortalStorageAdmittedPeer **owned_peer);
#ifdef __cplusplus
}
#endif
#endif
