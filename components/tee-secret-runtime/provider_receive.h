#ifndef IMORTAL_PROVIDER_RECEIVE_H
#define IMORTAL_PROVIDER_RECEIVE_H
#include "provider_binding.h"
/* Receive exactly one 96-byte IMPA0001 packet: magic[8], role:u32,
 * approved:u32, issued:u64, expires:u64, signature[64], integers big-endian.
 * Kernel sender PID/UID must match the pinned role actor. Returns a PARSED,
 * UNVERIFIED signature receipt; both receipts must still pass admission_verify.
 * Caller exclusively owns FDs and treats any failure as terminal (no retries).
 * Does not authenticate process measurements, PID lifetime or authority control. */
int imortal_provider_receive_receipt(const struct imortal_provider_channels *,
    int control,int store,const struct imortal_provider_request [2],unsigned role_index,
    struct imortal_provider_receipt *);
#endif
