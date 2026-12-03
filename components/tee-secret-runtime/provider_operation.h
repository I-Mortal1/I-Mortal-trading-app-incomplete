#ifndef IMORTAL_PROVIDER_OPERATION_H
#define IMORTAL_PROVIDER_OPERATION_H
#include "provider_receive.h"
/* Zero-initialize once. State is private worker-owned memory: never restore,
 * reset or accept it from an external caller. Every attempt burns the operation,
 * including malformed input. This local latch does not replace durable nonces. */
struct imortal_provider_operation {unsigned state;};
/* One-shot public admission proof only: no handle grant, key release or worker
 * activation. Mandatory independent callbacks and exclusive FD ownership.
 * Supervisor MUST interrupt blocked callbacks; local clocks only detect elapsed
 * deadlines on return. Pinned keys/profiles cannot come from receipt payloads. */
int imortal_provider_operation_run(struct imortal_provider_operation *,
    const struct imortal_provider_channels *,int control,int store,
    const struct imortal_provider_authority [2],const struct imortal_provider_request [2],
    imortal_provider_clock,imortal_provider_current,imortal_provider_consume,void *);
#endif
