#ifndef IMORTAL_CONTROL_EXEC_V2_H
#define IMORTAL_CONTROL_EXEC_V2_H
#include "control_exec.h"

/* Trusted native child only, never app/model API. Independently approved control
 * root/namespace identities + ELF/bootstrap hashes mandatory. Role3 is specific
 * to this loader; it uses the principal SDK's closed readonly directory layout,
 * NOT principal identity/authority. Existing Node/principal checks are unchanged.
 * Exact null stdio + FD3..10. FD8 sealed ELF/CLOEXEC; FD9 sealed PUBLIC configuration
 * survives exec and must be exactly 2528-byte IMCF0002 data.
 * FD10 must be nonblocking with matching canonical 250..5000ms timeouts. FD3/4/7/10 connected Unix SEQPACKET/PASSCRED; FD5/6 connected Unix
 * stream or SEQPACKET/PASSCRED, all distinct and inherited. Actual service-kind,
 * publisher/creator/writer/current profiles must be pinned by approved config.
 * Fixed argv and two public OpenSSL entries replace all ambient environment.
 * Entry MUST validate/decode approved FD9, close it and mark FD3..7/10 CLOEXEC before
 * readiness/guard admission. V2 host independently validates the full configuration and mandatory live
 * enrollment. This loader is not attestation, authority or production acceptance.
 * Success replaces process only; denial leaves descriptors caller-owned.
 * Native main-thread pre-guard only; no arbitrary argv/env/path or FD selector,
 * no key/credential loading and no model/app/FFI access. Supervisor mandatory.
 */
int imortal_control_exec_v2(const struct imortal_receiver_root_policy *,const uint8_t [32],const uint8_t [32]);
#endif
