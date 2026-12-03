#ifndef IMORTAL_CONTROL_AUTHORITY_EXCHANGE_H
#define IMORTAL_CONTROL_AUTHORITY_EXCHANGE_H
#include "control_authority_reply.h"
#include "control_nonce_request.h"
struct imortal_control_authority_ports {imortal_control_approval_clock clock;imortal_control_approval_current current;void *context;};
struct imortal_control_authority_exchange {
 unsigned used,busy,finished,sent,steps;pid_t owner,thread;
 struct timespec started,last;
 struct imortal_control_nonce_attempt nonce;
 struct imortal_control_approval approval;
 struct imortal_control_authority_reply reply;
 unsigned char request[132];
};
/* Trusted future V2 PRE-GUARD public enrollment/current exchange only. Copies
 * admitted inputs/compiled ports before callbacks. Exactly one random request,
 * one successful SEQPACKET send, actual-writer/request-bound receive and existing
 * P256 low-S/domain/time/current-key verification. No endpoints, caller FD, key
 * bytes, wire code/ports or activating defaults. Disjoint buffers; zero state
 * once. Begin is staging only; step0 pending,-1 terminal,1 scoped signed decision
 * only (expiry PUBLIC), never wallet signing or production acceptance.
 * One total monotonic <=channel timeout/5s budget starts BEFORE nonce/callbacks;
 * <=1024 observations. EAGAIN before send is pending; uncertain/partial send
 * terminal, never retransmitted. Retirement excluded so revocation cannot gate
 * cleanup. Authority must independently verify facts and durably burn nonce.
 * Legacy inventories unchanged. No guarded V2 factory/host/adapter supplied.
 * External guardian bounds callbacks/I/O. No app/model harness may call ports. */
/* I_Mortal begin rejects pairwise input/state overlap before reading or
 * mutating state. Aliased storage is unchanged; no callback or authority grant. */
int imortal_control_authority_exchange_begin(struct imortal_control_authority_exchange *,const struct imortal_control_admission *,const struct imortal_control_approval_profile *,const struct imortal_control_authority_channel *,unsigned,unsigned,unsigned,unsigned,const struct imortal_control_authority_ports *);
int imortal_control_authority_exchange_step(struct imortal_control_authority_exchange *,uint64_t *);
#endif
