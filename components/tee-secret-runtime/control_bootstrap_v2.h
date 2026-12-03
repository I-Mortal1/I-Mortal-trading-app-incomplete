#ifndef IMORTAL_CONTROL_BOOTSTRAP_V2_H
#define IMORTAL_CONTROL_BOOTSTRAP_V2_H
#include "control_bootstrap.h"
#include "control_descriptor_v2.h"
#define IMORTAL_CONTROL_BOOTSTRAP_V2_SIZE 2528
struct imortal_control_bootstrap_v2 {
 struct imortal_control_bootstrap base;
 struct imortal_control_descriptor_v2 descriptors;
};
/* Strict public-data SYNTAX decoder only, never enrollment/attestation/authority.
 * IMCF0002 is distinct from V1: unchanged canonical public base plus fixed FD10
 * authority record. No endpoint, path, FD selector, code, credential or private
 * key fields. Existing four canonical P256 keys stay distinct. Independently
 * approved exact hash/policy, actual kernel profiles and live services required.
 * Output zero on denial; all input/output buffers disjoint. */
int imortal_control_bootstrap_v2_decode(const uint8_t *,size_t,struct imortal_control_bootstrap_v2 *);
#endif
