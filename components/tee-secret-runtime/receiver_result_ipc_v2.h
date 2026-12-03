#ifndef IMORTAL_RECEIVER_RESULT_IPC_V2_H
#define IMORTAL_RECEIVER_RESULT_IPC_V2_H
#include "receiver_result_ipc.h"
#include "control_descriptor_v2.h"
struct imortal_receiver_result_ipc_v2 {
 unsigned used,busy,finished;pid_t owner,thread;
 struct timespec started,last;
 struct imortal_control_descriptor_v2 descriptors;
 struct imortal_receiver_result_ipc core;
};
/* Trusted dedicated V2 native verifier only, never app/model/FFI/wire state.
 * Reuses the UNCHANGED original result verifier core with a separately compiled
 * closed inventory bridge. EXACT fixed legacy inventory requests only; bridge
 * performs full V2 five-socket checks before/after existing callbacks and proofs.
 * Once per process, zero state once, disjoint buffers, keep state alive until
 * process termination. Caller metadata/ports independently admitted, not learned
 * from packet. SO_PEERCRED creator plus actual SCM writer still separately bound.
 * 1 at begin is staging only; step1 means original signatures, signed commit ACK,
 * currentness and authoritative adoption PORT all passed, not a lease/signer/
 * production authority. No durable production adopter/issuer is supplied.
 * No raw proof/key bytes exposed; no paths/FD selectors/code/default authority.
 * Original <=15s proof bound plus whole V2 staging budget; external guardian
 * mandatory for blocked ports. Failure after adoption never refunds that event.
 * V1 inventories remain unchanged and still reject FD10. */
int imortal_receiver_result_ipc_v2_begin(struct imortal_receiver_result_ipc_v2 *,const struct imortal_control_descriptor_v2 *,const struct imortal_receiver_result_claim *,const struct imortal_provider_authority [2],const struct imortal_registry_profile *,imortal_provider_clock,imortal_receiver_message_current,imortal_registry_admission,imortal_receiver_result_identity,imortal_receiver_result_adopt,void *);
int imortal_receiver_result_ipc_v2_step(struct imortal_receiver_result_ipc_v2 *);
#endif
