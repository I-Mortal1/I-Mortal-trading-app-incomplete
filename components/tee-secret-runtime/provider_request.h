#ifndef IMORTAL_PROVIDER_REQUEST_H
#define IMORTAL_PROVIDER_REQUEST_H
#include "provider_binding.h"
/* Public-only IMPAQ001 request, 188 bytes: magic[8], role:u32, version:u64,
 * authority fingerprint[32], workload[32], role binding[32], kernel channel
 * digest[32], nonce[32], started:u64. Integers big-endian. No key/URL/secret.
 * Independent provider MUST authenticate enrollment/current policy, not learn
 * authority or workload trust from this request. A requested fingerprint is not
 * authorization. Borrowed, exclusively owned FDs; any send failure is terminal. */
int imortal_provider_send_requests(const struct imortal_provider_channels *,
    int control,int store,const struct imortal_provider_authority [2],
    const struct imortal_provider_request [2]);
#endif
