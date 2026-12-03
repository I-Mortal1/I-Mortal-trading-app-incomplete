#ifndef IMORTAL_RECEIVER_PEERS_H
#define IMORTAL_RECEIVER_PEERS_H
#include <stdint.h>
#include <sys/types.h>
struct imortal_receiver_peer {
 unsigned role;
 pid_t creator_pid;
 uid_t creator_uid;
 gid_t creator_gid;
 uint8_t role_binding[32];
};
struct imortal_receiver_peers {
 unsigned version;
 uint8_t workload[32],policy[32];
 struct imortal_receiver_peer peers[2];
};
/* Native single-threaded pre-exec public preflight ONLY, not authentication or
 * current authority. Profiles must originate in independently approved policy,
 * never frames/model/HTTP. Borrows exactly FDs 3/4/5/6; caller exclusively owns
 * them. Null stdio required. Checks message FD5 and authority FD6 kernel creator
 * credentials and live distinct Unix streams; binds public metadata into a
 * deterministic digest. SO_PEERCRED describes socket creator, NOT each sender,
 * workload attestation, independent control, revocation or current authority.
 * No reads from sockets, path opens, key operations, FD grants or activation.
 * Output is zeroed on denial. Native loader separately validates sealed FDs3/4.
 * Per-message signed/current authority and durable anti-replay remain mandatory.
 */
int imortal_receiver_peers_check(const struct imortal_receiver_peers *,uint8_t output[32]);
#endif
