#ifndef IMORTAL_CONTROL_BOOTSTRAP_INPUT_H
#define IMORTAL_CONTROL_BOOTSTRAP_INPUT_H
#include "control_bootstrap.h"
typedef int (*imortal_control_configuration_current)(struct imortal_control_bootstrap,const uint8_t [32],void *);
/* Native MAIN thread pre-guard only, one attempt/process. Caller independently
 * supplies expected config hash/policy binding and compiled authenticated current
 * service. NEVER compute expected values from FD9 and call them approval.
 * Exact null stdio/FD3..7,9; FD9 sealed anonymous actor-owned data. Owns/closes
 * FD9 on first-attempt success or failure. Replay does not touch a reused FD9.
 * Verifies actual socket creator/inode/type; callback MUST independently admit
 * actual writers/workloads, policy, keys and account/session scope. PID metadata
 * alone is not attestation. Final FD3..7 CLOEXEC, output zero on denial.
 * Success is staged public configuration ONLY. On any denial terminate; flags
 * may be partially hardened. No rollback/fallback. Outer pidfd/whole-host policy
 * must bound callbacks/TOTAL startup; host must carry its original deadline into
 * subsequent readiness/factory stages. This API alone does not compose that host.
 */
int imortal_control_bootstrap_input(const uint8_t [32],const uint8_t [32],
 imortal_control_configuration_current,void *,struct imortal_control_bootstrap *);
#endif
