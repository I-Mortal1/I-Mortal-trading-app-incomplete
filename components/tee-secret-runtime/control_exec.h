#ifndef IMORTAL_CONTROL_EXEC_H
#define IMORTAL_CONTROL_EXEC_H
#include "receiver_root_policy.h"
enum {IMORTAL_ROOT_NATIVE_CONTROL=3};
/* Trusted native child only, never app/model API. Independently approved control
 * root/namespace identities + ELF/bootstrap hashes mandatory. Role3 is specific
 * to this loader; it uses the principal SDK's closed readonly directory layout,
 * NOT principal identity/authority. Existing Node/principal checks are unchanged.
 * Exact null stdio + FD3..9. FD8 sealed ELF/CLOEXEC; FD9 sealed PUBLIC configuration
 * survives exec. FD3/4/7 connected Unix SEQPACKET/PASSCRED; FD5/6 connected Unix
 * stream or SEQPACKET/PASSCRED, all distinct and inherited. Actual service-kind,
 * publisher/creator/writer/current profiles must be pinned by approved config.
 * Fixed argv and two public OpenSSL entries replace all ambient environment.
 * Entry MUST validate/decode approved FD9, close it and mark FD3..7 CLOEXEC before
 * readiness/guard admission. No bootstrap parser, factory ports, main service,
 * enrollment, proof, signing authority, supervisor or final client is supplied.
 * Success replaces process only; denial leaves descriptors caller-owned.
 */
int imortal_control_exec(const struct imortal_receiver_root_policy *,const uint8_t [32],const uint8_t [32]);
#endif
