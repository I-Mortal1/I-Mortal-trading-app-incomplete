package com.imortal.auth

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/** Executes the actual local cancellation gate. Persistence phases are modeled;
 * no Android database, server authorization or hardware acceptance is asserted. */
fun activationGateChecks(): Int {
    var checks=0
    fun denied(block:()->Unit){var failed=false;try{block()}catch(_:IllegalStateException){failed=true};check(failed);checks++}
    val gate=NativeActivationGate();gate.requireRequest();gate.requireRequest();checks++
    gate.begin();gate.checkOpen();checks++
    denied{gate.requireRequest()};denied{gate.begin()}
    gate.close();gate.close();denied{gate.checkOpen()};denied{gate.requireRequest()};denied{gate.begin()}
    val before=NativeActivationGate();before.close();denied{before.begin()};denied{before.requireRequest()}
    // Cancellation during verification is visible before modeled persistence.
    val concurrent=NativeActivationGate();concurrent.begin()
    val entered=CountDownLatch(1);val resume=CountDownLatch(1);val persisted=AtomicInteger(0);val denied=AtomicInteger(0)
    val unexpected=AtomicReference<Throwable?>()
    val worker=Thread {
        try {concurrent.checkOpen();entered.countDown();check(resume.await(5,TimeUnit.SECONDS));concurrent.checkOpen();persisted.incrementAndGet()}
        catch(_:IllegalStateException){denied.incrementAndGet()}
        catch(failure:Throwable){unexpected.set(failure)}
    }.apply{isDaemon=true;start()}
    try {check(entered.await(5,TimeUnit.SECONDS));concurrent.close()}finally{resume.countDown();worker.join(5000)}
    check(!worker.isAlive&&denied.get()==1&&persisted.get()==0&&unexpected.get()==null);checks++
    // Cancellation after a durable mutation cannot undo it, but must withhold
    // success and permanently fence this store instance.
    val post=NativeActivationGate();post.begin();val guard=NativeStoreTransactionGuard();var committed=false;var returned=false
    denied {
        guard.runClosedResource(open={AutoCloseable{}},operation={post.checkOpen();committed=true;post.close();1},afterClose={post.checkOpen()})
        returned=true
    }
    check(committed&&!returned);checks++
    var retried=false;denied{guard.run{retried=true}};check(!retried);checks++
    // Two simultaneous completion attempts can consume the gate only once.
    val one=NativeActivationGate();val start=CountDownLatch(1);val accepted=AtomicInteger(0);val rejected=AtomicInteger(0)
    val threads=(1..2).map{Thread{check(start.await(5,TimeUnit.SECONDS));try{one.begin();accepted.incrementAndGet()}catch(_:IllegalStateException){rejected.incrementAndGet()}}.apply{isDaemon=true;start()}}
    start.countDown();threads.forEach{it.join(5000)}
    check(threads.none{it.isAlive}&&accepted.get()==1&&rejected.get()==1);checks++
    return checks
}
fun main(){println("Passed ${activationGateChecks()+closedResourceChecks()+transactionGuardChecks()} JVM activation/lifecycle checks; no device acceptance.")}
