#ifndef IMORTAL_RECEIVER_FACTORY_H
#define IMORTAL_RECEIVER_FACTORY_H
#include "receiver_exchange.h"
struct imortal_receiver_factory {
 unsigned used,verified;
 struct imortal_receiver_exchange exchange;
};
/* Dedicated native admission child ONLY, under bounded provider supervision.
 * Zero-init once. Native caller establishes null stdio, exclusive fixed FD3/4/5/6
 * inventory and independently enrolled public profiles. Inputs are snapshotted
 * before guard initialization/callbacks. Guard is mandatory and irreversible here:
 * this process cannot subsequently exec Node or start a signer. Use a separate
 * measured sidecar/factory; no model/Node/plugin embedding or accepting adapters.
 * Paces pending steps by 10ms, at most 1024 calls, with <15s whole-factory bound.
 * Supervisor MUST interrupt blocked preparation/callbacks/kernel operations.
 * 1 means LOCAL CHILD proof validation only. Parent must NEVER treat clean exit
 * or a lifecycle-completed flag as authority, key release, signing permission or
 * an opaque peer lease. Authenticated result bridge is independently required.
 * Does not install a service, attest hardware, grant descriptors or read keys.
 */
int imortal_receiver_factory_run(struct imortal_receiver_factory *,
 const struct imortal_receiver_peers *,const struct imortal_provider_authority [2],
 const struct imortal_receiver_message *,imortal_provider_clock,
 imortal_receiver_message_current,imortal_receiver_message_consume,
 imortal_receiver_identity_current,void *);
#endif
