#ifndef IMORTAL_RECEIVER_PRINCIPAL_FACTORY_V2_H
#define IMORTAL_RECEIVER_PRINCIPAL_FACTORY_V2_H
#include "receiver_principal.h"
#include "receiver_control_v2.h"
/* Both actual V2 guards and exact FD3/4/5/6/10 are mandatory.
 * Fixed compiled principal resolver only; no caller-selected resolver.
 * Native-only, never expose state or callbacks to app/model/browser/FFI.
 * Guarded native composition, not a loader/enrollment endpoint. Trusted
 * measured launcher preloads the authenticated public projection/profile;
 * no paths, sockets, tokens or key bytes are accepted here. The projection
 * signer must differ from both message authority keys and result signer.
 * Lease ports retain their own independent context; mapper context belongs
 * only to current directory/key-admission services. Signature verification
 * occurs at AUTH after original proof verification and durable adoption.
 * One attempt/process. External pidfd watchdog remains mandatory. */
int imortal_receiver_principal_control_v2_begin(const struct imortal_control_descriptor_v2 *,
 const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 const struct imortal_receiver_lease_ports *,const struct imortal_receiver_principal_mapper *);
int imortal_receiver_principal_control_v2_step(void);
int imortal_receiver_principal_control_v2_close(void);
#endif
