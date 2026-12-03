#ifndef IMORTAL_CONTROL_AUTHORITY_CONTEXT_H
#define IMORTAL_CONTROL_AUTHORITY_CONTEXT_H
#include "control_authority_guarded.h"
struct imortal_control_authority_context {
 unsigned used,ready,operation,writer_pid,writer_uid,writer_gid;pid_t owner,thread;
 struct imortal_control_admission claim;
 struct imortal_control_approval_profile profile;
 struct imortal_control_authority_channel channel;
 struct imortal_control_authority_ports ports;
};
/* Trusted native private context, NEVER serialize/expose to app/model/browser.
 * Stage once BEFORE guard: copies independently admitted PUBLIC identities and
 * compiled ports; stages no nonce and invokes no callbacks. No key bytes, paths,
 * endpoints, wire-selected code or default authority. Stage success is NOT trust.
 * After both guards, fresh begins create separate once-only exchange states with
 * new kernel nonces and fresh live key-purpose checks. Same fixed admitted scope
 * and operation only; no post-guard rebinding. Context/ports live through all
 * exchanges; actual issuer must verify facts, revocation and durable replay.
 * Duplicate staging removes readiness; duplicate begin retires its exchange.
 * All buffers disjoint, private caller-owned states zero once; external guardian
 * mandatory. No V2 host/descriptor admission, issuer or production acceptance. */
/* I_Mortal overlap checks precede state reads/mutations. Aliased stage inputs
 * and guarded-begin context/output deny without altering their storage. Null
 * non-state inputs retain normal terminal-denial behavior; no overlap reset,
 * callback, credential or alternate admission path is introduced. */
int imortal_control_authority_context_stage(struct imortal_control_authority_context *,const struct imortal_control_admission *,const struct imortal_control_approval_profile *,const struct imortal_control_authority_channel *,unsigned,unsigned,unsigned,unsigned,const struct imortal_control_authority_ports *);
int imortal_control_authority_guarded_begin(struct imortal_control_authority_exchange *,const struct imortal_control_authority_context *);
#endif
