#ifndef IMORTAL_CONTROL_APPROVAL_H
#define IMORTAL_CONTROL_APPROVAL_H
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <time.h>
struct imortal_control_approval_profile {
 uint8_t public_key_der[91],authority_sha256[32],channel_key_sha256[32],channel_binding_sha256[32];
 uint64_t epoch;
 uint32_t actor_pid,actor_uid,creator_pid,creator_uid;
};
typedef int (*imortal_control_approval_clock)(uint64_t *,void *); /* UTC milliseconds */
typedef int (*imortal_control_approval_current)(struct imortal_control_approval_profile,const uint8_t [132],void *);
struct imortal_control_approval {
 unsigned used,busy,finished;pid_t owner,thread;
 struct imortal_control_approval_profile profile;uint8_t request[132];uint64_t started_ms,last_ms;
 struct timespec started,last;
 imortal_control_approval_clock clock;imortal_control_approval_current current;void *context;
};
/* PUBLIC decision codec/verification only; no transport, issuer, native host
 * adapter, wallet authority, private keys or accepting admission default.
 * Operations 1=enroll,2=current,3=retire; distinct magic/signing domain/ALPN from
 * registry/provider approvals. A trusted measured factory MUST supply and burn
 * a fresh unpredictable nonce for each attempt, including uncertain outcomes.
 * PID/UID/channel/key/digest fields must be independently admitted actual facts,
 * never app/model/wire identity labels. The digest must bind the approved host,
 * immutable runtime/root/namespaces/config/policy and compiled service roles.
 * current must verify that exact request and key-purpose admission/revocation
 * independently; signature/fingerprint validity alone establishes none of these.
 * Output/state/input buffers are disjoint. Zero-init state once; one verification
 * attempt, owner process/thread only. begin is staging only.
 * Duplicate begin and denied verification retire valid state. Missing output
 * consumes an attempt; output overlapping input/state is not cleared.
 * Verify1 is a fresh scoped PUBLIC decision, not signer enrollment, custody, transaction permission
 * or production acceptance. Mandatory external containment bounds callbacks.
 */
/* I_Mortal request/begin reject pairwise input/output/state overlap before
 * clearing output or reading/mutating state. Aliased buffers remain unchanged.
 * Opaque callback context is independently admitted, not a wire buffer. */
int imortal_control_approval_request(const struct imortal_control_approval_profile *,unsigned,const uint8_t [32],const uint8_t [32],uint8_t [132]);
int imortal_control_approval_begin(struct imortal_control_approval *,const struct imortal_control_approval_profile *,const uint8_t *,size_t,imortal_control_approval_clock,imortal_control_approval_current,void *);
int imortal_control_approval_verify(struct imortal_control_approval *,const uint8_t *,size_t,uint64_t *);
#endif
