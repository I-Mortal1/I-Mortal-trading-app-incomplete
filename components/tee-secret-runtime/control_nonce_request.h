#ifndef IMORTAL_CONTROL_NONCE_REQUEST_H
#define IMORTAL_CONTROL_NONCE_REQUEST_H
#include "control_admission.h"
struct imortal_control_nonce_attempt {unsigned used;pid_t owner,thread;};
/* Trusted native factory ONLY, not an app/model capability. Zero state once,
 * one attempt per state including failure. Exactly one NONBLOCKING getrandom
 * call, exact32 nonzero bytes; no retry, supplied nonce, RNG/file/env fallback,
 * private keys or callbacks. Existing public admission/key codec constructs the
 * request; expected profile/facts still require independent verification.
 * Actual local actor/UID/GID and nonroot main thread required. Distinct buffers
 * mandatory: overlap denies WITHOUT changing buffers; other output denials zero.
 * Success creates PUBLIC request only, not approval or signing permission.
 * Local used state is NOT durable nonce burning: authority-side persistent replay
 * control and currentness remain mandatory. Retire is supported without a local
 * currentness prerequisite so revocation does not suppress cleanup. Guardian must
 * bound codec/runtime execution. No production host adapter is supplied. */
int imortal_control_nonce_request(struct imortal_control_nonce_attempt *,const struct imortal_control_admission *,const struct imortal_control_approval_profile *,unsigned,unsigned char [132]);
#endif
