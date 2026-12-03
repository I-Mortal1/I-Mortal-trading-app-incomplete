package com.imortal.auth

/** Local lifecycle only, never an account grant. Consuming a one-shot attempt
 * must not erase cancellation of work already in progress. Checks are short
 * synchronized sections; close never waits for verification or database I/O. */
internal class NativeActivationGate {
    private var used=false
    private var closed=false
    @Synchronized fun requireRequest() { check(!used && !closed) { "Native activation unavailable" } }
    @Synchronized fun begin() { check(!used && !closed) { "Native activation unavailable" };used=true }
    @Synchronized fun checkOpen() { check(!closed) { "Native activation unavailable" } }
    @Synchronized fun close() { closed=true;used=true }
    override fun toString()="NativeActivationGate [redacted]"
}
