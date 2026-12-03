#ifndef IMORTAL_STAGED_ADMISSION_CLAIM_V1_H
#define IMORTAL_STAGED_ADMISSION_CLAIM_V1_H
#include "receiver_sealed_entry_v2.h"
#include "control_authority_channel.h"
#include <stddef.h>
#define IMORTAL_STAGED_ADMISSION_CLAIM_SIZE 864
struct imortal_staged_admission_claim_v1 {
 uint64_t epoch,started_at,expires_at,process_start_ticks[3];
 uint32_t supervisor_pid,supervisor_uid,supervisor_gid,child_pid[3];
 uint8_t nonce[32],boot_id_digest[32],image_manifest[32],supervisor_elf[32],policy[32],guardian[32];
 struct imortal_receiver_sealed_plan_v2 plans[3];
 uint8_t scopes[3][32];
 struct imortal_control_authority_channel authority;
};
/* I_Mortal PUBLIC canonical claim only, not signing, attestation or admission.
 * IMSA0001, fixed 864 bytes, big endian, reserved4 zero. No raw FD numbers,
 * pointers, struct padding, paths, callback addresses, credentials or keys.
 * SHA256 domain includes NUL: I_MORTAL:STAGED-RECEIVER-ADMISSION:V1.
 * Fresh nonce/epoch/time and all facts must originate in independently checked
 * kernel/runtime/enrollment observations. Decoding cannot establish their truth.
 * Independent signatures/current trust/durable nonce burning remain mandatory;
 * no approval key/profile is learned from these bytes and no service is supplied.
 * Caller supplies valid readable/writable buffers. Range overflow/overlap deny
 * without modifying buffers. Otherwise outputs are zero on denial. */
int imortal_staged_admission_claim_v1_encode(const struct imortal_staged_admission_claim_v1 *,uint8_t [864]);
int imortal_staged_admission_claim_v1_decode(const uint8_t *,size_t,struct imortal_staged_admission_claim_v1 *);
int imortal_staged_admission_claim_v1_digest(const struct imortal_staged_admission_claim_v1 *,uint8_t [32]);
#endif
