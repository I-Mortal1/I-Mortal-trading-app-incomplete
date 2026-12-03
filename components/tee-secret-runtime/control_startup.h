#ifndef IMORTAL_CONTROL_STARTUP_H
#define IMORTAL_CONTROL_STARTUP_H
#include "control_bootstrap_input.h"
#include "projection_startup.h"
struct imortal_control_startup_ports {
 imortal_control_configuration_current configuration_current;void *configuration_context;
 struct imortal_receiver_lease_ports lease;
 imortal_registry_clock principal_clock;
 imortal_registry_admission principal_admission;
 imortal_receiver_principal_current principal_current;void *principal_context;
 imortal_projection_bootstrap_current publisher_current;void *publisher_context;
};
struct imortal_control_startup {
 unsigned used,busy,terminal;
 pid_t owner,thread;
 struct timespec started,last;
 struct imortal_control_bootstrap configuration;
 struct imortal_control_startup_ports ports;
 struct imortal_projection_startup projection;
};
/* Trusted native entry composition, NOT main()/transport/enrollment or an app
 * API. Zero-initialize once. Independently supplied hash/policy + complete
 * compiled authenticated ports required; none come from public FD9 fields.
 * Snapshot ports before configuration callbacks. One monotonic budget begins
 * BEFORE FD9 staging and remains authoritative through readiness/guard factory.
 * Begin 1=staged only; step0=pending,1=guarded factory INITIALIZED ONLY,-1=retire.
 * Any denial may be after guard/partial FD hardening: no fallback or retry.
 * If the input reader is not invoked FD9 remains caller-owned. Otherwise it
 * closes FD9. FD7 lifetime follows projection_startup. Caller must retain all
 * native state/contexts through guarded control close and external retirement.
 * An outer watchdog still MUST cover exec/pre-entry, callbacks and full group.
 */
int imortal_control_startup_begin(struct imortal_control_startup *,const uint8_t [32],
 const uint8_t [32],const struct imortal_control_startup_ports *);
int imortal_control_startup_step(struct imortal_control_startup *);
#endif
