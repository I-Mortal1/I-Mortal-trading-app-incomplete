#ifndef IMORTAL_RECEIVER_STREAM_H
#define IMORTAL_RECEIVER_STREAM_H
#include "receiver_bundle.h"
#include <time.h>
struct imortal_receiver_stream {
 unsigned used,phase,received,steps;
 struct imortal_receiver_peers peers;
 struct imortal_receiver_message message;
 uint64_t device[2],inode[2];
 struct timespec started,last;
 uint8_t packet[IMORTAL_RECEIVER_BUNDLE_SIZE];
};
/* Already-guarded, single-threaded native child only. Zero-initialize once.
 * Exclusively owns fixed FD3/4/5/6 inventory; borrows descriptors, never closes
 * them here. FD6 is the independently pinned authority relay, must have
 * SO_PASSCRED enabled BEFORE begin. Both streams must initially be drained.
 * Approved message/profile must originate at actual admitted native factory.
 * No sockets/paths/environment/keys or accepting profiles created here.
 * Caller bounds the enclosing child with the native watchdog; no internal spin.
 */
int imortal_receiver_stream_begin(struct imortal_receiver_stream *,
 const struct imortal_receiver_peers *,const struct imortal_receiver_message *);
/* One nonblocking recvmsg per call, at most 1024 calls and <15 monotonic seconds.
 * Returns -1 terminal denial, 0 pending, 1 exact PARSED BUT UNVERIFIED raw bundle.
 * Output MUST be a distinct 264-byte buffer, not alias any state memory. It is
 * zero on pending/denial. Every chunk requires exact kernel writer credentials.
 * Received SCM_RIGHTS are closed and denied; truncation/unknown ancillary denies.
 * Completion requires both streams drained/live and strict bundle decode, NOT
 * signature/current authority/nonce approval. Caller MUST use bundle_operation
 * before granting anything. Terminal state cannot retry; failure retires channel
 * at the supervisor/factory. No signer, credential release or opaque handle.
 */
int imortal_receiver_stream_step(struct imortal_receiver_stream *,uint8_t [IMORTAL_RECEIVER_BUNDLE_SIZE]);
#endif
