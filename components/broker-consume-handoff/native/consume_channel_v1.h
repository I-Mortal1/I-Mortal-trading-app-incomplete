/* I_Mortal experimental coordinator channel, not a production role or ABI. */
#ifndef I_MORTAL_CONSUME_CHANNEL_V1_H
#define I_MORTAL_CONSUME_CHANNEL_V1_H
#include "consume_codec_v1.h"
struct I_Mortal_consume_channel_pin_v1 {
 uint64_t device,inode;
 uint32_t creator_pid,creator_uid,creator_gid,writer_pid,writer_uid,writer_gid,timeout_ms;
 uint8_t consumer_binding[32];
};
struct I_Mortal_consume_channel_attempt_v1 {
 unsigned used,finished,sent,busy,steps;
 uint32_t owner,thread,started_ns,last_ns;
 uint64_t started_sec,last_sec;
 struct I_Mortal_consume_channel_pin_v1 pin;
 struct I_Mortal_consume_request_v1 expected;
 uint8_t request[224];
};
/* Zero state once; valid stable disjoint buffers. Experimental Linux PRE-GUARD
 * fixed FD14 only, null stdio and no other inherited handles. Does not change
 * channel flags, close FD14, create sockets/listeners or accept wire-selected
 * pins/paths/endpoints/callbacks. Caller supplies independently admitted pins.
 * SO_PEERCRED creator and SCM_CREDENTIALS actual writer remain distinct.
 * Any step -1 retires valid state, including missing/aliased output and a call
 * before Begin. No subsequent Begin may revive it. Aliased output is not cleared.
 * Single owning thread and stable disjoint buffers remain mandatory.
 * Begin1 stages public context; step0 pending,-1 terminal,1 parsed UNSIGNED
 * claim with kernel writer match only. Never runtime admission, trusted UTC,
 * durable burn/currentness proof, signing or authorization. External guardian
 * and real independent services remain mandatory. Existing FD12/host roles are
 * unchanged and do NOT admit FD14. Other platforms explicitly deny; their native
 * transports are unimplemented, not equivalent accepted adapters. */
int I_Mortal_consume_channel_v1_begin(struct I_Mortal_consume_channel_attempt_v1 *,const struct I_Mortal_consume_channel_pin_v1 *,const struct I_Mortal_consume_request_v1 *);
int I_Mortal_consume_channel_v1_step(struct I_Mortal_consume_channel_attempt_v1 *,uint32_t *);
#endif
