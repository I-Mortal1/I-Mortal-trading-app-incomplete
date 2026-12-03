#ifndef IMORTAL_CONTROL_OBSERVATION_H
#define IMORTAL_CONTROL_OBSERVATION_H
#include "receiver_root_policy.h"
#include <stddef.h>
struct imortal_control_observation {
 struct imortal_receiver_root_policy root;
 unsigned actor_pid,parent_pid,bootstrap_creator_pid,bootstrap_creator_uid,bootstrap_creator_gid,bootstrap_flags;
 uint64_t process_start_ticks,bootstrap_device,bootstrap_inode;
 unsigned char boot_id_hash[32];
};
/* Public byte parsers only: current 52-field stat ABI; unknown layout denies.
 * Parsing is not evidence of file origin or actual measurements. */
int imortal_control_stat_start(const unsigned char *,size_t,unsigned,unsigned,uint64_t *);
int imortal_control_boot_hash(const unsigned char *,size_t,unsigned char [32]);
/* Trusted dedicated native PRE-GUARD host only, never an app/model tool.
 * No caller paths/selectors/callbacks. Reads ONLY /, fixed /proc/self/stat,
 * /proc/sys/kernel/random/boot_id and six /proc/self/ns handles. Inspects only
 * borrowed fixed FD7 (Unix SEQPACKET/PASSCRED), never reads its messages or closes
 * it. No env, cmdline, keys, credentials, arbitrary file read/write or shell API.
 * Requires nonroot equal real/effective UID/GID, main thread, NoNewPrivs and a
 * single-thread stat record and zero effective/permitted/inheritable capabilities. Validates procfs/nsfs object types; two matching
 * bounded snapshots. Outputs zero on denial, temporary descriptors always close.
 * Root role3 is a FIXED PURPOSE TAG, NOT observed authority. SO_PEERCRED identifies
 * the channel creator, NOT the actual writer/publisher after fork/exec. Parent
 * PID and bootstrap creator PID are reported separately, never silently equated.
 * FD7 creator metadata must NOT be substituted for the authority-channel peer
 * or actual publisher identity; those require separate authenticated checks.
 * Local matching snapshots are NOT atomic attestation, immutable image hashes,
 * authenticated peer enrollment, trust/currentness or approval. They require an
 * independently admitted mount/runtime/authority policy and real verification.
 * Image/config/port/policy/claim/guardian hashes are NOT collected by this API.
 * Fixed proc reads may block: the external host guardian remains mandatory.
 */
int imortal_control_observe(struct imortal_control_observation *);
#endif
