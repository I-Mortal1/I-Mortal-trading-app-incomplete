#ifndef IMORTAL_CONTROL_STARTUP_V2_H
#define IMORTAL_CONTROL_STARTUP_V2_H
#include "control_bootstrap_input_v2.h"
#include "projection_startup_v2.h"
struct imortal_control_startup_v2_ports {
 imortal_control_configuration_v2_current configuration_current;void *configuration_context;
 struct imortal_receiver_lease_ports lease;
 imortal_registry_clock principal_clock;imortal_registry_admission principal_admission;
 imortal_receiver_principal_current principal_current;void *principal_context;
 imortal_projection_bootstrap_current publisher_current;void *publisher_context;
};
/* Trusted measured native launcher ONLY, never app/model/browser/FFI.
 * Private copied PUBLIC config + independently approved hash/policy and compiled
 * service ports; no credential/private key/signing API. One attempt/process.
 * First begin owns FD9 and FD7. Owned terminal failures close/retire owned state;
 * invalid reentrant/foreign calls reject without mutating the owned operation.
 * SAME original monotonic budget begins BEFORE FD9 reading/approval, applies the
 * approved config limit (250..15000ms) and carries through wait/guard/factory.
 * Begin1=staged ONLY; step0=pending,1=guarded factory initialized ONLY,-1=deny.
 * No legacy fallback/reset. External guardian MUST kill stalled callbacks and
 * bound full host/group. Contexts live through V2 principal control close.
 * Immediately terminate after deny; no production enrollment supplied. */
int imortal_control_startup_v2_begin(const uint8_t [32],const uint8_t [32],const struct imortal_control_startup_v2_ports *);
int imortal_control_startup_v2_step(void);
#endif
