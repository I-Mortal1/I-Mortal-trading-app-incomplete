#ifndef IMORTAL_PROJECTION_STARTUP_V2_H
#define IMORTAL_PROJECTION_STARTUP_V2_H
#include "receiver_projection_bootstrap_v2.h"
/* Trusted dedicated native startup only, never model/app/browser/FFI.
 * One attempt/process, private copied public configuration/compiled ports only.
 * First begin owns FD7; all terminal outcomes close it. Exact six sockets and
 * no-new-privileges required before callbacks. No read during readiness, no
 * new connection/path/environment/key export/signing or caller-selected code.
 * Begin 1 is STAGED ONLY. Step 0=pending, 1=guarded factory initialized ONLY,
 * -1=terminal deny. One nonblocking readiness poll per step, at most 1024 steps.
 * SAME 250..15000ms monotonic deadline begins before callbacks and covers wait,
 * packet consumption, guard installation and factory startup. No reset/retry or
 * legacy fallback. External guardian must kill stalled callbacks. After deny
 * terminate the process; after success use/close the fixed V2 principal control.
 * Ports/contexts live until control close. No capability bytes are returned. */
int imortal_projection_startup_v2_begin(unsigned,const struct imortal_receiver_result_channel *,
 const struct imortal_control_descriptor_v2 *,const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 const struct imortal_receiver_lease_ports *,const struct imortal_receiver_principal_mapper *,
 imortal_projection_bootstrap_current,void *);
int imortal_projection_startup_v2_step(void);
#endif
