#ifndef IMORTAL_NATIVE_WORKER_H
#define IMORTAL_NATIVE_WORKER_H
#include "ed25519_core.h"
#include "sealed_lifecycle.h"
#include <sys/types.h>
struct imortal_worker_config {
    pid_t client_pid;
    uid_t client_uid;
    unsigned char engine_binding[32], bootstrap_operation[32], bootstrap_authorization[32];
};
/* No default main, listener, command-line credentials or accepting authority.
 * Trusted measured factory supplies the inherited seqpacket endpoint/config. */
int imortal_ed25519_worker_run(int descriptor, const struct imortal_worker_config *,
    imortal_engine_authority authority, void *authority_context);
struct imortal_worker_storage_plan {
    struct imortal_engine_operation seal,restore;
    uint64_t revision,previous_revision;
    unsigned char previous_digest[32];
};
/* Trusted factory callback supplies independently authorized lifecycle plans.
 * Public metadata only; this is not a client/IPC operation. */
enum imortal_worker_plan_phase { IMORTAL_WORKER_SEAL_PLAN=1,IMORTAL_WORKER_RESTORE_PLAN=2 };
typedef int (*imortal_worker_plan)(enum imortal_worker_plan_phase,struct imortal_engine_operation key,
    struct imortal_worker_storage_plan *,void *);
/* Internal public v1 registry binding. Provider authenticates enrollment and
 * exact current sealed record, atomically commits membership, then independently
 * checks currentness. No local-file/default implementation is supplied. */
struct imortal_worker_reference_record {
    unsigned protocol_version,purpose;
    unsigned char engine_binding[32],receipt_key_ref[32],receipt_public_key_digest[32];
    unsigned char key_ref[32],public_key[32],scope_digest[32],reference_envelope_digest[32];
    unsigned char enrollment_operation_digest[32],authorization_digest[32];
};
enum imortal_reference_phase { IMORTAL_REFERENCE_COMMIT=1,IMORTAL_REFERENCE_CURRENT=2 };
typedef int (*imortal_reference_registry)(enum imortal_reference_phase,
    struct imortal_worker_reference_record,void *);
struct imortal_worker_storage {
    int directory;
    struct imortal_storage_policy policy;
    imortal_dek_wrap wrap;
    imortal_dek_unwrap unwrap;
    void *dek_context;
    imortal_record_current current;
    void *record_context;
    imortal_record_commit commit;
    imortal_worker_plan plan;
    void *lifecycle_context;
    imortal_reference_registry reference_registry;
    void *reference_context;
};
/* Requires all storage providers. New receipt and wallet keys must pass seal,
 * publish, commit, unload and authenticated restore before any success reply.
 * For existing identities use the separate recovery entry point below; actual
 * cross-process HSM/authority recovery acceptance remains outstanding. */
int imortal_ed25519_worker_run_protected(int descriptor,const struct imortal_worker_config *,
    imortal_engine_authority,void *,const struct imortal_worker_storage *);
#define IMORTAL_RECOVERY_KEYS 15
struct imortal_worker_recovered_key {
    struct imortal_engine_operation restore;
    unsigned char reference_envelope_digest[32];
};
/* Internal native v1 snapshot, public-only; never accepted from client IPC.
 * Provider must authenticate the complete current registry and receipt pin. */
struct imortal_worker_recovery {
    unsigned protocol_version,count;
    unsigned char engine_binding[32],receipt_public_key[32];
    struct imortal_engine_operation receipt_restore;
    struct imortal_worker_recovered_key keys[IMORTAL_RECOVERY_KEYS];
};
typedef int (*imortal_recovery_load)(struct imortal_worker_recovery *,void *);
typedef int (*imortal_recovery_current)(struct imortal_worker_recovery,void *);
int imortal_ed25519_worker_run_recovered(int descriptor,const struct imortal_worker_config *,
    imortal_engine_authority,void *,const struct imortal_worker_storage *,
    imortal_recovery_load,imortal_recovery_current,void *);
#endif
