#ifndef IMORTAL_RECEIVER_PROJECTION_BOOTSTRAP_H
#define IMORTAL_RECEIVER_PROJECTION_BOOTSTRAP_H
#include "receiver_principal_factory.h"
#define IMORTAL_PROJECTION_BOOTSTRAP_SIZE 1336
typedef int (*imortal_projection_bootstrap_current)(struct imortal_receiver_result_channel,
 struct imortal_receiver_result_claim,void *);
/* Public packet only. Publisher cannot choose enrolled keys, callbacks or
 * expected channel identity. No secret, signer handle or bearer token fields. */
int imortal_receiver_projection_packet(const struct imortal_receiver_result_claim *,const uint8_t *,size_t,uint8_t [1336]);
/* Trusted measured launcher only; NOT an app/model API. Owns fixed FD7 for
 * this one attempt, alongside exact FD3/4/5/6 and null stdio. FD7 must already
 * have one queued Unix SEQPACKET with SO_PASSCRED/CLOEXEC. Independently admitted
 * profile pins creator AND actual writer; current port verifies measured sender
 * and exact account/session/frame. Kernel UID/PID checks are not attestation.
 * No wait, reconnect or retry. An external pidfd supervisor MUST bound callbacks.
 * Closes FD7 on every first-attempt outcome, then irreversibly enters guard and
 * composes the principal control factory. Existing four-FD guard remains intact.
 * 1 means factory initialized only, NOT signature/adoption/lease acceptance;
 * later native AUTH still verifies the projection and all current authorities.
 * Any denial terminates this launcher; never continue unguarded or fall back.
 */
int imortal_receiver_projection_start(const struct imortal_receiver_result_channel *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_channel *,
 const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],
 const struct imortal_registry_profile *,const struct imortal_receiver_lease_ports *,
 const struct imortal_receiver_principal_mapper *,imortal_projection_bootstrap_current,void *);
#endif
