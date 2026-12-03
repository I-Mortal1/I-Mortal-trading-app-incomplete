#ifndef IMORTAL_PRINCIPAL_EXEC_H
#define IMORTAL_PRINCIPAL_EXEC_H
#include "receiver_root_policy.h"
/* Trusted native principal child, not app/model or wallet signing API.
 * Already independently approved/current root policy and BOTH measured hashes
 * are mandatory. Fixed FD3 sealed ELF/CLOEXEC, FD4 sealed public bootstrap,
 * FD5/6 distinct connected Unix SEQPACKET/PASSCRED; exact inventory/null stdio.
 * No paths/argv/env/descriptor selections accepted. Python -I -S -B uses only
 * six compiled public environment entries (loader/OpenSSL/CA/locale), no ambient
 * variables. Authenticated publisher/actual writer/currentness and protected
 * services must be verified by the measured bootstrap before protected input.
 * PID/UID/PASSCRED is not attestation. Success replaces process, not authority.
 * This loader does not implement principal RPC, signer, sandbox, enrollment,
 * root immutability or independent service deployment. External supervision and
 * all final clients remain mandatory. Denial leaves FDs caller-owned.
 */
int imortal_principal_exec(const struct imortal_receiver_root_policy *,const uint8_t [32],const uint8_t [32]);
#endif
