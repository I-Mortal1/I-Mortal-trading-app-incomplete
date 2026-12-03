#ifndef IMORTAL_ED25519_CORE_H
#define IMORTAL_ED25519_CORE_H
#include <stddef.h>
#include <stdint.h>

/* Internal dedicated-worker API. No raw private key/seed import/export or FFI.
 * Authority must independently verify/consume committed root operations. */
enum imortal_engine_action { IMORTAL_ENROLL = 1, IMORTAL_SIGN = 2,
    IMORTAL_SEAL = 3, IMORTAL_RESTORE = 4, IMORTAL_FORGET = 5 };
enum imortal_engine_purpose { IMORTAL_SOLANA = 1, IMORTAL_ROBINHOOD = 2, IMORTAL_RECEIPT = 3 };
enum imortal_engine_phase { IMORTAL_CHECK = 1, IMORTAL_CONSUME = 2, IMORTAL_FINISH = 3 };
struct imortal_engine_operation {
    unsigned action, purpose;
    unsigned char operation_id[32], scope_digest[32], authorization_digest[32];
    unsigned char key_ref[32], public_key_digest[32], message_digest[32];
};
/* Passed by value: a callback cannot rebind the core's local operation. */
typedef int (*imortal_engine_authority)(enum imortal_engine_phase,
    struct imortal_engine_operation, void *);
int imortal_ed25519_init(imortal_engine_authority authority, void *context);
int imortal_ed25519_generate(const struct imortal_engine_operation *,
    unsigned char key_ref[32], unsigned char public_key[32]);
int imortal_ed25519_sign(const struct imortal_engine_operation *,
    const unsigned char *message, size_t length, unsigned char signature[64]);
int imortal_ed25519_close(void);

#define IMORTAL_SEAL_AAD 212
#define IMORTAL_SEALED_MAX 4372
struct imortal_storage_policy {
    unsigned char engine_binding[32], release_policy[32], wrapping_key_version[32];
};
/* Native protected-provider callbacks only. DEK is a random storage key, never
 * a wallet seed. They must verify actual HSM version/protection/current release.
 * No Python bridge, accepting default, or plaintext storage backend is supplied. */
typedef int (*imortal_dek_wrap)(const unsigned char dek[32],
    const unsigned char aad[IMORTAL_SEAL_AAD], unsigned char wrapped[4096],
    size_t *wrapped_length, void *context);
typedef int (*imortal_dek_unwrap)(const unsigned char *wrapped,size_t length,
    const unsigned char aad[IMORTAL_SEAL_AAD],unsigned char dek[32],void *context);
/* Public-only exact durable-record query. Independent authenticated current
 * authority must deny stale/uncommitted/ambiguous records; a local filesystem
 * check or operation authorization alone is insufficient. Passed by value. */
struct imortal_committed_record {
    unsigned action, purpose;
    uint64_t revision;
    unsigned char scope_digest[32],key_ref[32],public_key_digest[32],envelope_digest[32];
    struct imortal_storage_policy policy;
};
typedef int (*imortal_record_current)(struct imortal_committed_record,void *);
int imortal_ed25519_storage_configure(const struct imortal_storage_policy *,
    imortal_dek_wrap,imortal_dek_unwrap,void *,imortal_record_current,void *);
int imortal_ed25519_seal_aad(const struct imortal_engine_operation *,uint64_t revision,
    unsigned char aad[IMORTAL_SEAL_AAD]);
int imortal_ed25519_seal(const struct imortal_engine_operation *,uint64_t revision,
    unsigned char sealed[IMORTAL_SEALED_MAX],size_t *length);
int imortal_ed25519_restore(const struct imortal_engine_operation *,const unsigned char *sealed,size_t length);
int imortal_ed25519_forget(const struct imortal_engine_operation *);
#endif
