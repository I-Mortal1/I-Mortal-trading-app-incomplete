#ifndef IMORTAL_PROVIDER_BINDING_H
#define IMORTAL_PROVIDER_BINDING_H
#include "provider_channels.h"
#include "provider_admission.h"
/* Startup-only public digest, NOT authority admission. Caller must exclusively
 * own borrowed descriptors throughout construction and subsequent verification.
 * Does not prove declared actor identity, independence, measured code or liveness.
 * No descriptor grants, network messages, key operations or worker integration. */
int imortal_provider_channel_bindings(const struct imortal_provider_channels *,
    int control,int store,unsigned char output[2][32]);
/* Nonce must originate from the approved challenge authority. This helper does
 * not generate or approve a nonce and does not authorize the resulting request. */
int imortal_provider_bound_requests(const struct imortal_provider_channels *,
    int control,int store,const unsigned char nonce[32],uint64_t started_at,
    struct imortal_provider_request output[2]);
#endif
