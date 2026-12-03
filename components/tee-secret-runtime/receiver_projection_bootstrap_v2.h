#ifndef IMORTAL_RECEIVER_PROJECTION_BOOTSTRAP_V2_H
#define IMORTAL_RECEIVER_PROJECTION_BOOTSTRAP_V2_H
#include "receiver_projection_bootstrap.h"
#include "receiver_principal_factory_v2.h"
/* Trusted measured native launcher ONLY, never app/model/browser/FFI.
 * Once/process, owns FD7 on its first attempt. Exact startup FD3..7,10;
 * null stdio, nonroot main thread, no-new-privileges and zero capabilities.
 * Independent public identities and compiled service ports only, no private keys or
 * credentials acquired. Both creator and actual packet writer are required.
 * Closes FD7, irreversibly installs real process + V2 filesystem guards, then
 * requires exact FD3..6,10 and starts only the fixed V2 principal factory.
 * 1 is INITIALIZED ONLY, not signature/adoption/signing acceptance. Original
 * signed projection is verified during AUTH. No retry/fallback; immediately
 * terminate after denial. External guardian MUST interrupt blocked callbacks.
 * Context/ports must live through native control close. Global <15s budget
 * begins before any preflight/currentness callback. Legacy paths unchanged. */
int imortal_receiver_projection_v2_start(const struct imortal_receiver_result_channel *,
 const struct imortal_control_descriptor_v2 *,const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 const struct imortal_receiver_lease_ports *,const struct imortal_receiver_principal_mapper *,
 imortal_projection_bootstrap_current,void *);
#endif
