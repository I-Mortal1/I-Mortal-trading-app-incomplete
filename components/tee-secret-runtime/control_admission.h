#ifndef IMORTAL_CONTROL_ADMISSION_H
#define IMORTAL_CONTROL_ADMISSION_H
#include "control_approval.h"
#include "receiver_root_policy.h"
#define IMORTAL_CONTROL_ADMISSION_SIZE 448
struct imortal_control_admission {
 struct imortal_receiver_root_policy root;
 uint32_t actor_pid,creator_pid,creator_uid;
 uint64_t process_start_ticks;
 uint8_t boot_id[32],image_manifest[32],native_elf[32],configuration[32],policy_binding[32],compiled_ports[32],channel_binding[32],authority_policy[32],claim[32],guardian[32];
 uint64_t epoch;uint32_t total_ms,startup_ms;
};
/* Canonical PUBLIC metadata only, not attestation, approval or local discovery.
 * Fields MUST originate in independently verified actual runtime/kernel/policy
 * facts. Expected approval profile is separately admitted, NEVER decoded from
 * the same wire. Signature/digest validity cannot establish the facts or policy.
 * Fixed big-endian IMHD0001, 448 bytes, reserved8 zero. SHA256 domain includes
 * NUL: I-MORTAL:NATIVE-CONTROL-ADMISSION:V1. No struct-padding or pointer hashing.
 * Nonzero measured digests, role3, exact actor/creator/UID/channel/epoch binding,
 * positive root/ns/start identities and 250<=startup<=total<=15000 mandatory.
 * Buffers disjoint; outputs zero on denial. Factory supplies/burns fresh nonce.
 * No credentials, paths, env, key bytes, callback addresses or authority defaults.
 */
int imortal_control_admission_encode(const struct imortal_control_admission *,const struct imortal_control_approval_profile *,uint8_t [448]);
int imortal_control_admission_decode(const uint8_t *,size_t,const struct imortal_control_approval_profile *,struct imortal_control_admission *);
int imortal_control_admission_digest(const struct imortal_control_admission *,const struct imortal_control_approval_profile *,uint8_t [32]);
int imortal_control_admission_request(const struct imortal_control_admission *,const struct imortal_control_approval_profile *,unsigned,const uint8_t [32],uint8_t [132]);
#endif
