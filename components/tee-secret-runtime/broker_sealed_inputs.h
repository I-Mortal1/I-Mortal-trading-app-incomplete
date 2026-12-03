#ifndef I_MORTAL_BROKER_SEALED_INPUTS_H
#define I_MORTAL_BROKER_SEALED_INPUTS_H
#include <stdint.h>
#include "receiver_root_policy.h"

/* I_Mortal trusted native, single-threaded broker factory component ONLY.
 * Inputs are independently approved/current root identity and exact public
 * executable/bootstrap SHA256 values, never model/request/environment values.
 * FD3: sealed anonymous x86-64 ELF/CLOEXEC. FD4: sealed public bootstrap surviving
 * exec. FD5/6/7: fixed anonymous pipes as broker_pipe_entry.h specifies.
 * Reads ONLY these two public artifacts to hash them; no secret/credential input.
 * Copies supplied pins before use; full pipe/root checks precede/follow hashing.
 * Does not own/close FDs, execute, install filters, release input, establish TEE/
 * provenance/peer/epoch/replay authority or convert local hashes into approval.
 * Immutable point-of-use loader/dependencies, exclusive FD topology, independent
 * current admission and every protected-action check remain mandatory.
 * No production wiring; shared Linux backend source, not five-platform acceptance.
 */
int imortal_broker_sealed_inputs_check(const struct imortal_receiver_root_policy *,
                                     const uint8_t [32],const uint8_t [32]);
#endif
