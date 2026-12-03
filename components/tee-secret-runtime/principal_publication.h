#ifndef IMORTAL_PRINCIPAL_PUBLICATION_H
#define IMORTAL_PRINCIPAL_PUBLICATION_H
#include "receiver_principal.h"
struct imortal_principal_publication_attempt {unsigned used;};
/* Dedicated guarded native publisher ONLY; no app/model/Node embedding.
 * One attempt with independently admitted native claim, dedicated principal
 * public-key profile, actual clock/admission/current mapping ports. Verifies
 * IMPR0001+1296 public projection through EXISTING guarded signature verifier,
 * then constructs existing IMPB0001+SHA256(claim352)+projection (1336 bytes).
 * No paths, transport, secret/key handle, nonce adoption or enrollment. Output
 * is zero on denial. A valid output is public publication data, NOT approval
 * of a channel/session/transaction or authority to release credentials/sign.
 * This adds no publisher process or topology to the current three-role group.
 * Measured publisher/transport/current identity, bounded startup and original
 * native bootstrap/factory/adoption/lease checks remain mandatory.
 */
int imortal_principal_publication(struct imortal_principal_publication_attempt *,
 const struct imortal_receiver_result_claim *,const struct imortal_registry_profile *,
 const uint8_t *,size_t,imortal_registry_clock,imortal_registry_admission,
 imortal_receiver_principal_current,void *,uint8_t [1336]);
#endif
