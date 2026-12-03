#ifndef IMORTAL_REGISTRY_ADAPTER_H
#define IMORTAL_REGISTRY_ADAPTER_H
#include "registry_receipt.h"
#include "worker.h"
#define IMORTAL_REGISTRY_RESPONSE_MAX 1024
/* Public JSON only. Transport must implement approved authenticated TLS, fixed
 * service routing and bounded responses; no DEK/credential callback is supplied. */
typedef int (*imortal_registry_exchange)(const unsigned char *,size_t,
    unsigned char [IMORTAL_REGISTRY_RESPONSE_MAX],size_t *,void *);
struct imortal_registry_adapter_config {
    struct imortal_registry_profile profile;
    unsigned char engine_binding[32],receipt_key_ref[32],receipt_public_key_digest[32];
    imortal_registry_clock clock;
    imortal_registry_admission admitted;
    imortal_registry_exchange exchange;
    void *context;
};
struct imortal_registry_adapter {
    struct imortal_registry_adapter_config config;
    unsigned initialized,active,burned_count;
    unsigned char burned_commits[15][32];
};
/* Factory-owned context, initially zero. Immutable configuration after init.
 * No network listener, permissive TLS transport or accepting admission exists. */
int imortal_registry_adapter_init(struct imortal_registry_adapter *,const struct imortal_registry_adapter_config *);
int imortal_registry_worker_callback(enum imortal_reference_phase,struct imortal_worker_reference_record,void *);
/* Strict canonical JSON decoder, boolean receipts only. Output zero on failure.
 * Parsing is not authentication; worker callback always verifies the signature. */
int imortal_registry_decode(const unsigned char *,size_t,struct imortal_registry_receipt *);
#endif
