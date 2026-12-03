#ifndef IMORTAL_REGISTRY_RECEIPT_H
#define IMORTAL_REGISTRY_RECEIPT_H
#include <stddef.h>
#include <stdint.h>
/* Public-only internal v1 verifier. No network parser, discovery, secret inputs
 * or default authority. Snapshot results are deliberately unsupported here. */
enum imortal_registry_action { IMORTAL_REGISTRY_COMMIT=1,IMORTAL_REGISTRY_CURRENT=2,IMORTAL_REGISTRY_REVOKE=3 };
struct imortal_registry_profile {
    unsigned char public_key_der[128];
    size_t public_key_length;
    char key_version[512];
};
struct imortal_registry_challenge {
    unsigned action;
    unsigned char engine_binding[32],nonce[32],request_digest[32];
    uint64_t started_at;
};
struct imortal_registry_receipt {
    unsigned action,result;
    unsigned char engine_binding[32],nonce[32],request_digest[32],signature[64];
    uint64_t issued_at,expires_at;
};
typedef int (*imortal_registry_clock)(uint64_t *,void *);
typedef int (*imortal_registry_admission)(struct imortal_registry_profile,void *);
/* Returns 1 only for verified current acknowledgement; 0 is denied/uncertain.
 * Caller must create/burn a fresh challenge and never retry a mutation. Trusted
 * factory supplies the independently approved profile, clock and admission.
 * Copy decoded fixed fields into this API; never cast untrusted network bytes.
 */
int imortal_registry_verify(const struct imortal_registry_profile *,
    const struct imortal_registry_challenge *,const struct imortal_registry_receipt *,
    imortal_registry_clock,imortal_registry_admission,void *);
#endif
