#ifndef IMORTAL_PROVIDER_SUPERVISOR_H
#define IMORTAL_PROVIDER_SUPERVISOR_H
#include "provider_spawn.h"
#include "provider_watchdog.h"
struct imortal_provider_supervision {
    unsigned used,completed,cleanup_uncertain;
    struct imortal_provider_child child;
    struct imortal_provider_retirement retirement;
};
/* Dedicated single-threaded native Linux host ONLY. Entry is trusted compiled
 * code, never a plugin, command, model output or browser-supplied function.
 * Zero-initialize state once; reuse denies without overwriting owned handles.
 * Composes atomic spawn, blocked-child bootstrap, watchdog and retirement.
 * Entry runs ONLY in the released child; it must establish exact FD inventory,
 * null stdio, sandbox and guarded factory before processing protected input.
 * Entry returns exactly 1 for a clean process exit, any other value denies.
 * This call never returns in the child and never changes caller signal policy.
 * Optional parent_prepare is trusted, bounded, nonblocking native setup (e.g.
 * closing parent copies of child-only handles). It runs before child release;
 * any return other than 1 retires the still-blocked child. A stalled parent
 * requires external whole-host containment; the child watchdog is not yet armed.
 * A 1 result/completed flag describes lifecycle ONLY, NOT admission authority.
 * No key release, signer startup, credentials or authorization result channel.
 * Reaped handles are closed; if child.pid>0 and !retirement.reaped, caller MUST
 * retain child.pidfd/bootstrap, supervise, retire and reap before freeing state.
 * No unbounded reap, fork fallback or guarantee for uninterruptible kernel tasks.
 * This software composition is not an installed/attested production host.
 * A failed owned-handle close sets cleanup_uncertain and clears completed.
 * Numeric descriptors are invalidated after the single close attempt, never
 * retried: an error does not prove a descriptor is still owned. Retain the
 * uncertain lifecycle record for independent reconciliation/host containment;
 * do not interpret reaped or invalidated slots as confirmed channel closure.
 */
int imortal_provider_supervise(struct imortal_provider_supervision *,
    unsigned timeout_ms,int (*entry)(void *),int (*parent_prepare)(void *),void *context);
#endif
