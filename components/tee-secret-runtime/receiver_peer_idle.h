#ifndef IMORTAL_RECEIVER_PEER_IDLE_H
#define IMORTAL_RECEIVER_PEER_IDLE_H
#include "receiver_peers.h"
/* Guard-compatible public recheck for exclusively owned drained FD5/6 streams.
 * Same digest encoding as startup preflight. Requires no queued protocol bytes:
 * live-idle EAGAIN only; EOF, data, disconnect and other errors deny. Never consumes
 * data or receives ancillary FDs. Caller must serialize messages and drain exact
 * authenticated receipts before entry. This does NOT authenticate account/session
 * or measured code; signed/current authority remains mandatory. No syscall policy
 * relaxation. Use in guarded native child, never an app/model filesystem port. */
int imortal_receiver_peers_idle_check(const struct imortal_receiver_peers *,uint8_t output[32]);
#endif
