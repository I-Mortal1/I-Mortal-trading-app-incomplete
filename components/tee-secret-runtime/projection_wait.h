#ifndef IMORTAL_PROJECTION_WAIT_H
#define IMORTAL_PROJECTION_WAIT_H
#include "receiver_projection_bootstrap.h"
struct imortal_projection_wait {
 unsigned used,busy,terminal,steps,timeout_ms;
 pid_t owner,thread;
 struct timespec started,last;
 struct imortal_receiver_result_channel channel;
 struct imortal_receiver_result_claim claim;
 imortal_projection_bootstrap_current current;
 void *context;
};
/* Trusted pre-guard native child only. Zero-initialize once; caller owns FD7.
 * Exact FD3..7/null stdio and independently admitted public channel/claim/current
 * port required. No read/consume, new connection, path/env, sleep or retry.
 * 250..15000ms deadline and <=1024 steps; external pidfd supervisor must bound
 * callbacks and TOTAL startup lifetime including subsequent guard admission.
 * This does not extend claim/signature TTL or reauthorize expired work.
 * Begin 1=initialized only. Step 0=pending, 1=readable only, -1=terminal deny.
 * Readability is NOT packet validity, publisher identity, enrollment or proof.
 * After 1 invoke the unchanged projection_start immediately with the SAME pins
 * and independently approved factory parameters. It consumes/checks actual
 * writer, exact packet, signature/currentness later and irreversible guard.
 * On -1 terminate/retire; no unguarded fallback or reuse. No FDs close here.
 */
int imortal_projection_wait_begin(struct imortal_projection_wait *,unsigned,
 const struct imortal_receiver_result_channel *,const struct imortal_receiver_result_claim *,
 imortal_projection_bootstrap_current,void *);
int imortal_projection_wait_step(struct imortal_projection_wait *);
#endif
