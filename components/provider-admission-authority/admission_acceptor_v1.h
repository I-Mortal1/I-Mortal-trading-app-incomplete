#ifndef IMORTAL_ADMISSION_ACCEPTOR_V1_H
#define IMORTAL_ADMISSION_ACCEPTOR_V1_H
#include <stdint.h>
struct imortal_admission_listener_pin_v1 {
 uint64_t device,inode;
 uint32_t uid,gid,timeout_ms;
 uint16_t family,port;
 uint8_t address[16],scope[32];
};
typedef int (*imortal_admission_listener_current_v1)(struct imortal_admission_listener_pin_v1,void *);
/* I_Mortal trusted native host ONLY, never an app/model/FFI or guarded signer.
 * Fixed FD3 is an inherited, independently enrolled nonblocking CLOEXEC listener.
 * No socket creation, bind/listen/connect, path/env selection or key operation.
 * One attempt per dedicated nonroot, single-threaded, capability-free process.
 * Stdio must already be /dev/null; no extra descriptors or listener aliases.
 * current is mandatory independently authenticated compiled infrastructure,
 * never a request callback/plugin. External containment bounds callback stalls.
 * Returns one owned raw nonblocking CLOEXEC connection, or -1. Borrowed FD3 is
 * never closed; failure closes only the newly accepted handle once. No retries.
 * Success is NOT TLS/peer approval, runtime admission, nonce consumption or
 * signing authority. No accept loop, TLS loader, production entry point or
 * handoff to Python is installed. The protected worker guard is NOT weakened.
 */
int imortal_admission_accept_once_v1(const struct imortal_admission_listener_pin_v1 *,imortal_admission_listener_current_v1,void *);
/* I_Mortal inherited kernel CLOCK_MONOTONIC deadline. Zero/expired/extending
 * deadlines deny; no local-budget fallback. Same one-attempt latch as above. */
int imortal_admission_accept_before_v1(const struct imortal_admission_listener_pin_v1 *,imortal_admission_listener_current_v1,void *,uint64_t);
struct imortal_admission_capsule_v1 {uint8_t bytes[192];};
typedef int (*imortal_admission_handoff_current_v1)(struct imortal_admission_capsule_v1,void *);
/* I_Mortal TRUSTED native role transition only; never app/model/FFI.
 * Input/output buffers stable and disjoint. Accepts one connection, prepares
 * PUBLIC sealed IMAH0001 metadata and rechecks mandatory handoff policy before
 * mapping accepted socket->FD3 and readonly capsule->FD4. It never execs, loads
 * keys, starts TLS, creates a listener or grants admission. Both FDs CLOEXEC;
 * an independently measured launcher/loader is still required. Valid disjoint
 * output is zero on pre-transition denial. Listener is borrowed until commit.
 * Failure AFTER commit begins immediately _exit(126); never unsafe return or
 * retry. External containment must bound callbacks and retire the whole group.
 * Scope/hash observations alone are not authority. No independent service or
 * production handoff is installed by this software primitive.
 */
int imortal_admission_accept_map_once_v1(const struct imortal_admission_listener_pin_v1 *,imortal_admission_listener_current_v1,imortal_admission_handoff_current_v1,void *,struct imortal_admission_capsule_v1 *);
struct imortal_admission_capsule_pin_v1 {
 uint64_t device,inode;
 struct imortal_admission_capsule_v1 expected;
};
/* I_Mortal trusted fixed FD4 reader, never app/model/FFI. Expected file identity
 * AND exact public bytes must be independently enrolled, not self-observed from
 * FD4. Mandatory currentness is trusted compiled infrastructure. One attempt;
 * stable disjoint buffers. First-attempt valid output is zero on denial.
 * Borrows FD3/FD4 without closing or changing flags/offsets. Requires pre-guard
 * containment and exact inventory. Success is only public readback, not TLS,
 * authority admission or signing. No Python bridge/launcher is installed. */
int imortal_admission_read_capsule_once_v1(const struct imortal_admission_capsule_pin_v1 *,imortal_admission_handoff_current_v1,void *,struct imortal_admission_capsule_v1 *);
#endif
