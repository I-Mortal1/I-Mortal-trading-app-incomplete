#ifndef I_MORTAL_BROKER_ATOMIC_WRITER_H
#define I_MORTAL_BROKER_ATOMIC_WRITER_H
#include "broker_writer_pipe.h"
#include "broker_request_schema.h"
#include <time.h>
/* I_Mortal inactive native supervisor candidate, PUBLIC market frames only.
 * Dedicated guarded single-threaded process, one attempt for its whole lifetime.
 * Factory exclusively owns immutable inputs, endpoint, callback and context;
 * never expose these through app/model/browser/FFI or construct them from wire.
 * This port MUST independently verify current exact action/identity/epoch/proof,
 * deadline, catalog/page scope, child/channel admission and durable single-use
 * reservation, atomically committed under authoritative revocation ordering.
 * It supplies the authoritative local-monotonic expiry for this exact reservation;
 * the writer independently rejects expiry before the syscall.
 * It must reject reuse of the earlier proof-adoption nonce as a new reservation.
 * No cached success flags, unsigned receipts or caller-selected service ports.
 * Watchdog must terminate blocked callbacks and retire the whole child tree.
 * Returning 1 below means ONLY that the kernel accepted one whole public frame,
 * never that its consumer executed/completed an action. Any other return requires
 * terminal channel/child retirement, reconciliation, no retry/refund/rebinding.
 * Reservation remains consumed after any later failure. No factory/service is
 * wired here; this API is not deployed or accepted on any client platform.
 */
typedef int (*imortal_broker_action_reserve)(struct imortal_receiver_message,
                                            struct imortal_broker_writer_pipe,struct timespec *,void *);
int imortal_broker_atomic_write(const struct imortal_receiver_message *,
    const struct imortal_broker_writer_pipe *,const uint8_t *,size_t,
    imortal_broker_action_reserve,void *);
#endif
