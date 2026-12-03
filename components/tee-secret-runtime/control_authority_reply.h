#ifndef IMORTAL_CONTROL_AUTHORITY_REPLY_H
#define IMORTAL_CONTROL_AUTHORITY_REPLY_H
#include "control_authority_channel.h"
#include <sys/types.h>
#include <time.h>
struct imortal_control_authority_reply {
 unsigned used,finished,steps;pid_t owner,thread;
 unsigned writer_pid,writer_uid,writer_gid;
 struct imortal_control_authority_channel channel;
 unsigned char request_hash[32];struct timespec started,last;
};
/* Trusted future V2 native transport ONLY. Zero state once, disjoint buffers.
 * Stages pre-guard FD10 creator preflight and exact public request scope. Writer
 * identity is separately independently admitted, NEVER inferred from creator.
 * No sends, paths, endpoints, caller FDs, env/keys/shell or wire-selected code.
 * Step:0 pending,-1 terminal denial,1 PUBLIC FRAME ONLY. MSG_DONTWAIT; <=1024
 * observations and channel timeout <=5s. Verifies kernel SCM_CREDENTIALS actual
 * writer, exact120 IMHCR001 and SHA256(original132 request). Rejects truncation,
 * unknown/duplicate ancillary data and SCM_RIGHTS, closing received rights.
 * Borrowed FD10 is never closed/changed. Disjoint output is zero unless step1;
 * overlapping output is rejected without clearing it or corrupting attempt state.
 * Duplicate begin retires the attempt. State/input overlap is rejected.
 * Success DOES NOT verify signature, timestamp, currentness, durable replay or
 * approval; caller MUST use the separate signed-decision verifier and admitted
 * key purpose/currentness. External guardian mandatory. Existing legacy hosts
 * still reject FD10; no V2 factory/adapter or production admission supplied. */
int imortal_control_authority_reply_begin(struct imortal_control_authority_reply *,const struct imortal_control_authority_channel *,unsigned,unsigned,unsigned,const unsigned char [132]);
int imortal_control_authority_reply_step(struct imortal_control_authority_reply *,unsigned char [120]);
#endif
