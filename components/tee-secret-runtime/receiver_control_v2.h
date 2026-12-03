#ifndef IMORTAL_RECEIVER_CONTROL_V2_H
#define IMORTAL_RECEIVER_CONTROL_V2_H
#include "receiver_control.h"
#include "receiver_lease_v2.h"
/* Trusted dedicated native control host only, not app/model/browser/FFI.
 * Independently admitted PUBLIC profile, exact FD3/4/5/6/10 and both real V2
 * guards required. Privately owns the V2 pending lease; no handle/key bytes leave.
 * Fixed existing four-operation wire protocol, actual SCM sender on each command,
 * no model-selected callbacks/paths/code, signer or credential acquisition.
 * One attempt/process; no retry/reset. Returns staged only, never authority. */
int imortal_receiver_control_v2_begin(const struct imortal_control_descriptor_v2 *,
 const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],
 const struct imortal_registry_profile *,const struct imortal_receiver_lease_ports *,
 imortal_receiver_principal_resolver,void *);
/* Original -1 deny, 0 pending, 1 reply sent, 2 RELEASE reply sent semantics.
 * Reply means public scoped verification/retirement, NOT transaction signing.
 * Guardian must terminate blocked callbacks; close on every terminal outcome.
 * All contexts must outlive close. Retirement never refunds durable adoption. */
int imortal_receiver_control_v2_step(void);
int imortal_receiver_control_v2_close(void);
#endif
