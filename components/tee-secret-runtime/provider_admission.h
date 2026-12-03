#ifndef IMORTAL_PROVIDER_ADMISSION_H
#define IMORTAL_PROVIDER_ADMISSION_H
#include <stddef.h>
#include <stdint.h>
struct imortal_provider_authority {
    unsigned role;
    uint64_t version;
    unsigned char public_key_der[128],fingerprint[32];
    size_t public_key_length;
};
struct imortal_provider_request {
    unsigned role;
    uint64_t started_at;
    unsigned char workload[32],role_binding[32],channel_digest[32],nonce[32];
};
struct imortal_provider_receipt {
    unsigned approved;
    uint64_t issued_at,expires_at;
    unsigned char signature[64];
};
typedef int (*imortal_provider_clock)(uint64_t *,void *);
typedef int (*imortal_provider_current)(struct imortal_provider_authority,struct imortal_provider_request,void *);
/* Must atomically consume the shared nonce for BOTH role requests in independent
 * durable state. Return exactly 1 once. No default/local ledger is supplied. */
typedef int (*imortal_provider_consume)(struct imortal_provider_request,struct imortal_provider_request,uint64_t,void *);
/* Public-only fixed structs; never cast network bytes or learn keys from receipts.
 * Factory pins independently enrolled keys/versions and kernel-bound requests.
 * Role-currentness/nonce ports must be authenticated, durable and deadline-bound.
 * This verifier does not install provider FDs in any existing worker entrypoint. */
int imortal_provider_admission_verify(const struct imortal_provider_authority [2],
    const struct imortal_provider_request [2],const struct imortal_provider_receipt [2],
    imortal_provider_clock,imortal_provider_current,imortal_provider_consume,void *);
#endif
