package com.imortal.auth

/** Tests the production lifecycle helper on the JVM. No Android SQLite or TEE
 * execution is claimed; fake resources only inject ordering/cleanup failures. */
fun closedResourceChecks(): Int {
    var checks=0
    fun denied(block:()->Unit) { var failed=false;try{block()}catch(_:Throwable){failed=true};check(failed);checks++ }
    val events=mutableListOf<String>()
    class Resource(val fail:Boolean=false):AutoCloseable { override fun close(){events+="close";if(fail)error("synthetic close")} }
    val good=NativeStoreTransactionGuard()
    val value=good.runClosedResource(open={events+="open";Resource()},operation={events+="body";42},afterClose={check(events.last()=="close");events+="validate"})
    check(value==42 && events==listOf("open","body","close","validate"));checks++
    for(mode in listOf("open","body","close","post-close","revoked-on-close")){
        events.clear();val guard=NativeStoreTransactionGuard();var authorized=true;var returned=false
        denied {
            guard.runClosedResource(open={
                events+="open";if(mode=="open")error("synthetic open")
                object:AutoCloseable{override fun close(){events+="close";if(mode=="revoked-on-close")authorized=false;if(mode=="close")error("synthetic close")}}
            },operation={events+="body";if(mode=="body")error("synthetic body");7},afterClose={
                check(events.last()=="close");events+="validate";if(mode=="post-close")error("synthetic fsync");check(authorized)
            })
            returned=true
        }
        check(!returned);checks++
        if(mode!="open"){check(events.count{it=="close"}==1);checks++}
        if(mode in listOf("open","body","close")){check("validate" !in events);checks++}
        var reentered=false;denied{guard.run{reentered=true}};check(!reentered);checks++
    }
    // Close must not replace the primary body failure; use preserves suppression.
    val guard=NativeStoreTransactionGuard();var primaryCaught=false
    try { guard.runClosedResource(open={Resource(true)},operation={throw IllegalArgumentException("synthetic body")},afterClose={error("must not run")}) }
    catch(failure:IllegalArgumentException){primaryCaught=true;check(failure.suppressed.size==1);checks++}
    check(primaryCaught);checks++
    return checks
}
fun main(){println("Passed ${closedResourceChecks()+transactionGuardChecks()} JVM transaction/lifecycle checks; no device acceptance.")}
