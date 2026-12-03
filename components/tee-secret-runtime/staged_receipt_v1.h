#ifndef IMORTAL_STAGED_RECEIPT_V1_H
#define IMORTAL_STAGED_RECEIPT_V1_H
#include "staged_admission_claim_v1.h"
#define IMORTAL_STAGED_RECEIPT_SIZE 160
struct imortal_staged_receipt_profile_v1 { uint8_t public_key_der[91],fingerprint[32]; uint64_t epoch; };
/* I_Mortal public signature verification ONLY. Profile must be independently
 * enrolled for this purpose; never derive it from the receipt. UTC seconds now
 * must come from trusted clock. No transport, issuer, replay store or admission
 * body. Success is NOT current trust, observation truth or release permission.
 * Wire: IMSR0001, epoch8, claim digest32, key fingerprint32, issued8, expires8,
 * raw P256 r32/s32 (low S). SHA256 signing domain includes terminating NUL.
 * No private-key inputs/outputs or software signing implementation. */
int imortal_staged_receipt_v1_verify(const struct imortal_staged_receipt_profile_v1 *,const struct imortal_staged_admission_claim_v1 *,const uint8_t *,size_t,uint64_t);
#endif
