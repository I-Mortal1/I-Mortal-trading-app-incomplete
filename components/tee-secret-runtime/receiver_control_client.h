#ifndef IMORTAL_RECEIVER_CONTROL_CLIENT_H
#define IMORTAL_RECEIVER_CONTROL_CLIENT_H
#include "receiver_control.h"
struct imortal_receiver_control_reply {
 unsigned opcode,sequence;
 uint64_t expires_ms;
 struct imortal_receiver_principal principal;
};
/* Must verify the ACTUAL enrolled measured server/channel and current trust,
 * not a wire label or SO_PEERCRED alone. No accepting production default. */
typedef int (*imortal_receiver_control_peer_current)(struct imortal_receiver_result_channel,
 struct imortal_receiver_result_claim,void *);
/* Public codec only, never authority. Output zeroed on invalid input. */
int imortal_receiver_control_reply_decode(const uint8_t *,size_t,
 const struct imortal_receiver_result_claim *,unsigned,unsigned,
 struct imortal_receiver_control_reply *);
/* Dedicated already-guarded native relay ONLY. Exclusive fixed FD3: CLOEXEC Unix
 * SEQPACKET/SO_PASSCRED; exact FD3/4/5/6, null stdio. Profile pins local inode,
 * socket creator AND actual reply actor separately. One instance/attempt per
 * process, snapshots independently admitted scope and mandatory trusted ports.
 * No path, executable, arbitrary descriptor, environment, credential or keys. */
int imortal_receiver_control_client_begin(const struct imortal_receiver_result_channel *,
 const struct imortal_receiver_result_claim *,imortal_provider_clock,
 imortal_receiver_control_peer_current,void *);
/* Queues only a fixed operation. 1 means pending, not authorization. Reserve
 * sequence 256 for release; ADMIT once, CHECK/AUTH only after admission. */
int imortal_receiver_control_client_request(unsigned);
/* -1 terminal deny, 0 pending, 1 authenticated scoped reply, 2 retirement ACK.
 * One nonblocking send/recvmsg per poll, 8192 total polls/<15s including calls.
 * Output includes PUBLIC IDs/expiry only; NEVER native capabilities/session
 * tokens. Caller must pace polls and use external watchdog for stalled ports.
 * A reply authenticates this transport operation, not a wallet signature. */
int imortal_receiver_control_client_poll(struct imortal_receiver_control_reply *);
/* Local cleanup, not confirmed server retirement. Does not close borrowed FD3.
 * Caller MUST retire/close the exclusively owned channel on every outcome.
 * Unknown release/admission outcomes must remain reserved and be reconciled. */
int imortal_receiver_control_client_close(void);
#endif
