#ifndef IMORTAL_CONTROL_HOST_V2_H
#define IMORTAL_CONTROL_HOST_V2_H
#include "control_exec.h"
#include "control_startup_v2.h"
struct imortal_control_host_v2_admission {
 struct imortal_receiver_root_policy root;
 uint8_t configuration_sha256[32],policy_binding[32];
 unsigned total_ms;
 struct imortal_control_startup_v2_ports startup;
 int (*current)(const uint8_t [32],void *);
 int (*retire)(const uint8_t [32],void *);
 void *context;
};
/* MANDATORY compiled production adapter: no weak symbol/default implementation,
 * command/env/plugin loading, wire callback address or accepting local discovery.
 * Returns only independently authenticated PUBLIC admission + fixed typed ports.
 * Must verify actual measured host/root/namespaces, config/policy and all service
 * identities/current trust independently. Never acquires credentials/private-key bytes.
 * Returned contexts live through retirement; retire is attempted ONCE after
 * successful ownership even if currentness is later revoked. Guard-compatible
 * fixed IPC only after startup; external guardian interrupts stalled callbacks.
 * This repository supplies NO production definition. Test adapters stay outside
 * images. A main executable cannot link until a reviewed adapter is supplied.
 */
int imortal_control_host_v2_enroll(struct imortal_control_host_v2_admission *);
/* Dedicated single-threaded child only; immediately exit after return. One
 * attempt/process. Fixed argv and two public OpenSSL env entries, null stdio,
 * exact FD3..7,9,10 and independent role3/root policy required. Global entry clock
 * begins BEFORE adapter enrollment, <=15 seconds across startup/requests/retire.
 * 0 means scoped control RELEASE acknowledged + cleanup ONLY, never admission,
 * wallet signing, a completed trade, a safe refund, or whole-group acceptance.
 * 77 means DENY/unknown retirement; no retry, restart or fallback. */
int imortal_control_host_v2_entry(int,char **);
#endif
