package com.imortal.auth

/** Serializes one store instance and permanently fences uncertain operations.
 * A fresh instance must inspect durable state; this is not rollback protection
 * or permission to retry a transaction against the server. */
internal class NativeStoreTransactionGuard {
    private var unavailable = false
    private var running = false

    @Synchronized
    fun <T> run(operation: () -> T): T {
        if (unavailable || running) {
            unavailable = true
            error("Native store unavailable")
        }
        running = true
        try {
            val result = operation()
            check(!unavailable) { "Native store unavailable" }
            return result
        } catch (failure: Throwable) {
            // Also covers cancellation, failed rollback, commit, close and fsync.
            // Do not reuse this instance after any uncertain transaction outcome.
            unavailable = true
            throw failure
        } finally {
            running = false
        }
    }

    /** A result is not publishable until resource close and final validation
     * succeed. Any failure fences this instance through the same run boundary. */
    fun <R: AutoCloseable, T> runClosedResource(open: () -> R, operation: (R) -> T,
        afterClose: () -> Unit): T = run {
        val result = open().use { operation(it) }
        afterClose()
        result
    }

    override fun toString() = "NativeStoreTransactionGuard [redacted]"
}
