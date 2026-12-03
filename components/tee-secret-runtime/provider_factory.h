#ifndef IMORTAL_PROVIDER_FACTORY_H
#define IMORTAL_PROVIDER_FACTORY_H
#include "provider_operation.h"
struct imortal_provider_factory_state {unsigned used;struct imortal_provider_operation operation;};
/* Dedicated native admission child, after atomic spawn/watchdog bootstrap.
 * Caller supplies independently enrolled public profiles and ports, never
 * browser/provider-supplied authority configuration. State is worker-owned and
 * zero-initialized once. Requires null standard streams and EXACTLY control,
 * two role provider sockets and optional protected store; no arbitrary FD list.
 * Initializes the guard before admission, rechecks inventory after callbacks.
 * No credential input, key release, signing worker startup or accepting defaults.
 * Caller must terminate the child after return and keep watchdog supervision.
 * This is not a production measured launcher or complete filesystem sandbox. */
int imortal_provider_factory_admit(struct imortal_provider_factory_state *,
    const struct imortal_provider_channels *,int control,int store,
    const struct imortal_provider_authority [2],const struct imortal_provider_request [2],
    imortal_provider_clock,imortal_provider_current,imortal_provider_consume,void *);
#endif
