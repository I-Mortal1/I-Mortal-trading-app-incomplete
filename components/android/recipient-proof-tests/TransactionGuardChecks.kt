package com.imortal.auth

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Executes the production transaction fence on the JVM. No Android SQLite,
 * biometric hardware, persistence or TEE acceptance is asserted here. */
fun transactionGuardChecks(): Int {
    var checks = 0
    fun denied(block: () -> Unit) {
        var failed = false
        try { block() } catch (_: Throwable) { failed = true }
        check(failed); checks++
    }
    val successful = NativeStoreTransactionGuard()
    check(successful.run { 1 } == 1 && successful.run { 2 } == 2); checks++
    for (failure in listOf(IllegalStateException("synthetic"), AssertionError("synthetic"),
        java.util.concurrent.CancellationException("synthetic"))) {
        // Each can occur at validation, rollback, commit, fsync or close. The
        // fence covers the entire real transaction rather than only its body.
        val guard = NativeStoreTransactionGuard()
        denied { guard.run<Unit> { throw failure } }
        var entered = false
        denied { guard.run { entered = true } }
        check(!entered); checks++
    }
    val recursive = NativeStoreTransactionGuard()
    denied { recursive.run { denied { recursive.run { error("must not enter") } } } }
    denied { recursive.run { error("must not enter") } }

    val serialized = NativeStoreTransactionGuard()
    val entered = CountDownLatch(1); val release = CountDownLatch(1)
    val secondAttempt = CountDownLatch(1); val secondEntered = CountDownLatch(1)
    val count = AtomicInteger(0); val error = AtomicReference<Throwable?>()
    fun thread(block: () -> Unit) = Thread {
        try { block() } catch (failure: Throwable) { error.compareAndSet(null, failure) }
    }.apply { isDaemon = true; start() }
    val first = thread { serialized.run {
        check(count.incrementAndGet() == 1); entered.countDown()
        check(release.await(5, TimeUnit.SECONDS)); check(count.decrementAndGet() == 0)
    } }
    var second: Thread? = null
    try {
        check(entered.await(5, TimeUnit.SECONDS))
        second = thread { secondAttempt.countDown(); serialized.run {
            check(count.incrementAndGet() == 1); secondEntered.countDown()
            check(count.decrementAndGet() == 0)
        } }
        check(secondAttempt.await(5, TimeUnit.SECONDS))
        check(!secondEntered.await(100, TimeUnit.MILLISECONDS)); checks++
    } finally { release.countDown(); first.join(5000); second?.join(5000) }
    check(!first.isAlive && second?.isAlive == false && error.get() == null &&
        secondEntered.count == 0L); checks++
    val uncertain = NativeStoreTransactionGuard()
    val inFailure = CountDownLatch(1); val finishFailure = CountDownLatch(1)
    val queuedAttempt = CountDownLatch(1); val queuedRan = AtomicInteger(0)
    val deniedCount = AtomicInteger(0)
    val failing = thread {
        try { uncertain.run {
            inFailure.countDown(); check(finishFailure.await(5, TimeUnit.SECONDS))
            error("synthetic uncertain commit")
        } } catch (_: IllegalStateException) { deniedCount.incrementAndGet() }
    }
    var queued: Thread? = null
    try {
        check(inFailure.await(5, TimeUnit.SECONDS))
        queued = thread {
            queuedAttempt.countDown()
            try { uncertain.run { queuedRan.incrementAndGet() } }
            catch (_: IllegalStateException) { deniedCount.incrementAndGet() }
        }
        check(queuedAttempt.await(5, TimeUnit.SECONDS))
    } finally { finishFailure.countDown(); failing.join(5000); queued?.join(5000) }
    check(!failing.isAlive && queued?.isAlive == false && deniedCount.get() == 2 &&
        queuedRan.get() == 0 && error.get() == null); checks++
    return checks
}
