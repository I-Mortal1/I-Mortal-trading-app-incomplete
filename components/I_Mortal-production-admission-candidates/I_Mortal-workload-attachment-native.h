/* I_Mortal UNSELECTED internal native workload interface.
 * Source contract only: no implementation or accepted production provider.
 * Never expose these functions/types to model tools, wire DTOs, client bindings
 * or browser/WASM. Do not package this candidate as a working native backend.
 */
#ifndef I_MORTAL_WORKLOAD_ATTACHMENT_NATIVE_H
#define I_MORTAL_WORKLOAD_ATTACHMENT_NATIVE_H

#ifdef __cplusplus
extern "C" {
#endif

/* All objects originate inside independently admitted native services.
 * They are not caller-owned structs, JSON values, fingerprints as authority,
 * serialized handles or callback implementations. No software test object can
 * stand in for an enrolled authority. Object layout deliberately unavailable.
 */
struct I_Mortal_admitted_native_context;
struct I_Mortal_resolved_workload_role;
struct I_Mortal_native_attachment;
struct I_Mortal_public_workload_result;

enum I_Mortal_attachment_result {
    I_MORTAL_ATTACHMENT_DENIED = 0,
    I_MORTAL_ATTACHMENT_PREPARED = 1,
    I_MORTAL_ATTACHMENT_RUNNING = 2,
    I_MORTAL_ATTACHMENT_RETIRED = 3,
    I_MORTAL_ATTACHMENT_RETIREMENT_UNCERTAIN = 4
};

/* Internal supervisor use only. Resolver chooses the image, dependency closure,
 * platform backend, account/role/epoch and limits from independent current
 * authority. No command/path/argv/env/mount/URL/policy/key input is accepted.
 *
 * Fresh output slot must be null. Failure leaves it null unless cleanup is
 * uncertain, in which case an exclusively owned quarantine object is returned.
 * The caller retains that object; uncertainty is not successful retirement.
 * The only success is PREPARED with a non-null object. A quarantine object
 * requires RETIREMENT_UNCERTAIN, never DENIED/PREPARED/RUNNING. A null result
 * does not prove no descendants exist: the independent owner must establish
 * containment/cleanup before returning DENIED. Never overwrite an occupied slot.
 */
enum I_Mortal_attachment_result I_Mortal_attachment_prepare(
    const struct I_Mortal_admitted_native_context *context,
    const struct I_Mortal_resolved_workload_role *role,
    struct I_Mortal_native_attachment **out_attachment);

/* Validate actual immutable executable/loader/dependencies and kernel tree,
 * identity, descriptors, mount/network/token exclusion at point of use.
 * Revalidate independent current trust/revocation/epoch before releasing the
 * already-contained payload. No diagnostic marker or status enum authorizes it.
 * Reentrant, foreign-owner, stale, retired or unsupported objects deny.
 */
enum I_Mortal_attachment_result I_Mortal_attachment_start(
    struct I_Mortal_native_attachment *attachment);

/* Independent checks at every actual broker/effect boundary remain mandatory;
 * this monitor alone cannot authorize signing, fetches, file or account access.
 * Any drift/expiry/revocation permanently retires this instance's effect path.
 */
enum I_Mortal_attachment_result I_Mortal_attachment_check_current(
    struct I_Mortal_native_attachment *attachment);

/* Bounded, idempotent owned-tree retirement with independent watchdog coverage.
 * Do not reuse numeric identities/handles after ambiguous close or cleanup.
 * No restart through this object: a restart requires fresh native admission.
 */
enum I_Mortal_attachment_result I_Mortal_attachment_retire(
    struct I_Mortal_native_attachment *attachment);

/* Release only an independently reviewed bounded public result after successful
 * retirement. Never serialize the attachment/context, policies, credentials,
 * raw provider data, tokens, signing handles, memory addresses or error payload.
 * Result ownership/freeing is internal; no opaque pointer crosses client IPC.
 * The result is borrowed, immutable and valid only while this attachment is
 * retained. Copy only the validated bounded public wire result before release;
 * do not retain the pointer, expose its address or independently free it.
 */
enum I_Mortal_attachment_result I_Mortal_attachment_public_result(
    struct I_Mortal_native_attachment *attachment,
    const struct I_Mortal_public_workload_result **out_result);

/* Consume ownership only after independently confirmed whole-tree retirement,
 * closure of owned channels and absence of in-flight users/borrowers. Requires
 * the original native owner and a non-null owned slot. Successful release
 * returns RETIRED and atomically clears the caller's slot. Failure leaves the
 * slot/object owned and unchanged; uncertain cleanup must stay quarantined.
 * Never force-free a running/uncertain object, accept a copied/raw pointer as
 * authority, close a reused numeric handle or use release to bypass retirement.
 * Any internal reclamation failure must retain ownership/quarantine; a status
 * code cannot erase responsibility. No destructor fallback launches effects.
 */
enum I_Mortal_attachment_result I_Mortal_attachment_release(
    struct I_Mortal_native_attachment **owned_attachment);

/* Platform implementations remain required independently:
 * Windows: kernel tree ownership plus real image/files/network/token exclusion.
 * Linux: atomic cgroup/native identity + immutable image/mount/network boundary.
 * macOS: native whole-tree and immutable code/sandbox enforcement.
 * iOS/Android: no untrusted local launch until accepted native device isolation.
 * Browser: no implementation of this ABI; only approved typed public broker IPC.
 * No fallback backend, weak stub, caller attestation or single-platform parity.
 * Functions intentionally have no implementation here; do not link a dummy
 * provider to clear that missing dependency. Production/signing remain DENY.
 */

#ifdef __cplusplus
}
#endif
#endif
