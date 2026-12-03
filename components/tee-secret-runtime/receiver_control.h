#ifndef IMORTAL_RECEIVER_CONTROL_H
#define IMORTAL_RECEIVER_CONTROL_H
#include "receiver_lease.h"
#define IMORTAL_RECEIVER_CONTROL_REQUEST_SIZE 96
#define IMORTAL_RECEIVER_CONTROL_REPLY_SIZE 1112
enum {IMORTAL_CONTROL_ADMIT=1,IMORTAL_CONTROL_CHECK=2,IMORTAL_CONTROL_AUTHENTICATE=3,IMORTAL_CONTROL_RELEASE=4};
struct imortal_receiver_principal {char account[257],agent[257],device[257],session[257];};
/* Independently resolve VERIFIED actual channel/frame to public account IDs.
 * Never infer IDs from request/model text or return credentials/session tokens.
 * Must enforce account/agent/device/session binding to this precise claim.
 */
typedef int (*imortal_receiver_principal_resolver)(struct imortal_receiver_result_claim,struct imortal_receiver_principal *,void *);
int imortal_receiver_control_decode(const uint8_t *,size_t,const struct imortal_receiver_result_claim *,unsigned *,unsigned *);
int imortal_receiver_control_encode(unsigned,unsigned,uint64_t,const struct imortal_receiver_result_claim *,const struct imortal_receiver_principal *,uint8_t [IMORTAL_RECEIVER_CONTROL_REPLY_SIZE]);
/* Dedicated already-guarded native sidecar only, one control instance/attempt
 * per process. Fixed FD3 result IPC; FD4 CLOEXEC Unix SEQPACKET + SO_PASSCRED;
 * exact FD3/4/5/6, null stdio. Caller supplies independently admitted profiles.
 * FD4 actor is actual per-packet sender, creator is separately pinned. Both
 * profiles bind the exact actual caller channel; metadata alone is not trust.
 * Starts private pending lease, never exposes its handle or raw bytes.
 */
int imortal_receiver_control_begin(const struct imortal_receiver_result_channel *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 const struct imortal_receiver_lease_ports *,imortal_receiver_principal_resolver,void *);
/* -1 terminal deny; 0 pending; 1 reply sent (not transaction authority);
 * 2 confirmed native retirement reply sent, terminal. One nonblocking transport
 * operation per step. 256 commands/8192 steps/<15s total. Caller must pace polls;
 * external pidfd watchdog MUST terminate blocked callbacks. No pipelining while
 * proof/reply pending; no retry/reset. Close/retire channels on every outcome.
 */
int imortal_receiver_control_step(void);
int imortal_receiver_control_close(void);
#endif
