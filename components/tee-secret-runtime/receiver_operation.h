#ifndef IMORTAL_RECEIVER_OPERATION_H
#define IMORTAL_RECEIVER_OPERATION_H
#include "receiver_message.h"
#include "receiver_peers.h"
struct imortal_receiver_operation {unsigned used,verified;};
typedef int (*imortal_receiver_identity_current)(struct imortal_receiver_peers,
 struct imortal_receiver_message,void *);
/* Dedicated already-guarded native admission child, NOT Node/model embedding.
 * Caller supplies independently enrolled peer/key profiles and receipts from
 * authenticated transport. Identity port must resolve actual peer/frame to
 * authoritative account/session/request bindings, not trust body claims.
 * No defaults. Snapshots all public inputs; burns attempt on every invocation.
 * Rechecks kernel peer bindings, guard and identity around current/nonce ports.
 * Supervisor MUST bound blocked callbacks. A post-consume failure never refunds
 * nonce consumption. Does not implement durable storage, attestation, receipt
 * transport or mint a peer handle; no signer/credential/key release operation.
 * Uses fixed FD3/4/5/6 sidecar inventory; sealed-loader/bootstrap integration
 * still requires an approved measured factory and exclusive FD ownership.
 */
int imortal_receiver_operation_run(struct imortal_receiver_operation *,
 const struct imortal_receiver_peers *,const struct imortal_provider_authority [2],
 const struct imortal_receiver_message *,const struct imortal_provider_receipt [2],
 imortal_provider_clock,imortal_receiver_message_current,
 imortal_receiver_message_consume,imortal_receiver_identity_current,void *);
#endif
