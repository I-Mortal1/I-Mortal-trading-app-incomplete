#ifndef IMORTAL_RECEIVER_RESULT_IPC_H
#define IMORTAL_RECEIVER_RESULT_IPC_H
#include "receiver_result.h"
#include <sys/types.h>
#include <time.h>
struct imortal_receiver_result_channel {
 unsigned version;
 pid_t creator_pid,actor_pid;
 uid_t creator_uid,actor_uid;
 gid_t creator_gid,actor_gid;
 uint64_t device,inode;
 uint8_t binding[32];
};
struct imortal_receiver_result_ipc {
 unsigned used,phase,verified,steps,observed;uint64_t last_authority;
 struct timespec started,last;
 struct imortal_receiver_result_channel channel;
 struct imortal_receiver_result_claim claim;
 struct imortal_provider_authority authorities[2];
 struct imortal_registry_profile root;
 struct imortal_receiver_result_attempt attempt;
 imortal_provider_clock clock;imortal_receiver_message_current current;
 imortal_registry_admission admitted;imortal_receiver_result_identity identity;
 imortal_receiver_result_adopt adopt;void *context;
 uint8_t packet[IMORTAL_RECEIVER_RESULT_SIZE];
};
/* Guarded dedicated native verifier only, never Node/model/plugin API.
 * Independent native admission supplies ACTUAL control-channel binding, creator,
 * sender PID/UID/GID and local socket dev/inode. Never learn them from the packet.
 * Fixed FD3 must be CLOEXEC Unix SEQPACKET with SO_PASSCRED; exact FD3/4/5/6 and
 * null stdio mandatory. Creator can differ from actor after supervised fork;
 * per-packet SCM_CREDENTIALS, not SO_PEERCRED alone, pins the actual child sender.
 * Caller exclusively owns channel, zero-initializes state once and supervises
 * blocked callbacks. Kernel identity alone is not attestation or approval.
 */
int imortal_receiver_result_ipc_begin(struct imortal_receiver_result_ipc *,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,
 const struct imortal_provider_authority [2],const struct imortal_registry_profile *,
 imortal_provider_clock,imortal_receiver_message_current,imortal_registry_admission,
 imortal_receiver_result_identity,imortal_receiver_result_adopt,void *);
/* One nonblocking recvmsg per call, 1024 calls/<15s including proof callbacks.
 * -1 terminal deny, 0 pending, 1 full proof verified and durable adoption approved.
 * Requires exact 520-byte packet and exact sender credentials; closes/denies
 * rights, malformed/truncated/unknown ancillary, wrong sender and EOF/no packet.
 * Child may exit after sending: exit status is not read or trusted. Retire the
 * one-result channel after either terminal outcome; never process another packet
 * or reinterpret queued data. No raw result, key, signer or lease is returned.
 */
int imortal_receiver_result_ipc_step(struct imortal_receiver_result_ipc *);
#endif
