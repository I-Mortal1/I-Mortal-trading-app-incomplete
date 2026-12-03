package com.imortal.auth

import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import java.util.UUID

fun activationChecks(path: String): Int {
    val values=Files.readAllLines(Path.of(path)).map { Base64.getDecoder().decode(it) }
    val issuer=values[0];val payload=values[1];val signature=values[2]
    val text=payload.toString(Charsets.US_ASCII)
    fun field(name: String)=Regex("\"$name\":\"([^\"]+)\"").find(text)!!.groupValues[1]
    val request=field("request_digest");val envelope=field("envelope_digest")
    val subject=mapOf("account_ref" to "a".repeat(64),"device_ref" to "b".repeat(64),"session_ref" to "c".repeat(64),"grant_ref" to "d".repeat(64))
    var now=1700000000L;var tick=100L;var allowed=true;var checks=0
    fun ok(value: Boolean) { check(value);checks++ }
    fun deny(call: () -> Unit) { try { call() } catch (_: Exception) { checks++;return };error("Unsafe activation accepted") }
    fun verifier(origin: String="https://wallet.example",req: String=request,env: String=envelope,commit: String="e".repeat(64),revision: Long=1,nonce: String="2".repeat(64)): NativeSessionActivation {
        val profile=NativeSessionStoreProfile(origin,subject.getValue("account_ref"),subject.getValue("device_ref"),UUID.randomUUID(),issuer) { allowed }
        return NativeSessionActivation(profile,subject,req,env,commit,revision,nonce,{now},{tick})
    }
    run {
        var channelCalls=0
        val profile=NativeSessionStoreProfile("https://wallet.example",subject.getValue("account_ref"),
            subject.getValue("device_ref"),UUID(0,1),issuer) { channelCalls++;true }
        val inconsistent=object : Map<String,String> by subject {
            override fun get(key: String): String? = if(key=="session_ref") "invalid-public-subject" else subject[key]
        }
        deny { NativeSessionActivation(profile,inconsistent,request,envelope,"e".repeat(64),1,"2".repeat(64),{now},{tick}) }
        ok(channelCalls==0)
    }
    run {
        var armed=false;var nested=false
        lateinit var reentrant: NativeSessionActivation
        val reentrantProfile=NativeSessionStoreProfile("https://wallet.example",subject.getValue("account_ref"),
            subject.getValue("device_ref"),UUID.randomUUID(),issuer) {
            if(armed && !nested) {
                nested=true;now++;tick++
                reentrant.checkLive()
                now--;tick--;armed=false;nested=false
            };true
        }
        reentrant=NativeSessionActivation(reentrantProfile,subject,request,envelope,"e".repeat(64),1,"2".repeat(64),{now},{tick})
        armed=true;deny { reentrant.requestBytes() };deny { reentrant.requestBytes() }
    }
    val valid=verifier();val verified=valid.accept(payload,signature)
    ok(verified.digest==NativeSessionEnvelope.digest(NativeSessionActivation.DOMAIN.toByteArray()+payload+signature))
    deny { valid.accept(payload,signature) }
    for(v in listOf(verifier(origin="https://other.example"),verifier(req="9".repeat(64)),verifier(env="9".repeat(64)),
        verifier(commit="9".repeat(64)),verifier(revision=2),verifier(nonce="9".repeat(64)))) deny { v.accept(payload,signature) }
    val changed=signature.clone();changed[0]=(changed[0].toInt() xor 1).toByte()
    deny { verifier().accept(payload,changed) };deny { verifier().accept(payload,signature+byteArrayOf(0)) }
    deny { verifier().accept(byteArrayOf(),signature) }
    val expired=verifier();now+=30;deny { expired.accept(payload,signature) };now-=30
    val rollback=verifier();now--;deny { rollback.requestBytes() };now++;deny { rollback.requestBytes() }
    val monotonic=verifier();tick+=60_000_000_000L;deny { monotonic.requestBytes() };tick-=60_000_000_000L
    val revoked=verifier();allowed=false;deny { revoked.requestBytes() };allowed=true;deny { revoked.requestBytes() }
    // Valid issuer signatures over malformed/over-scoped payloads still fail.
    val signingKey=java.security.KeyPairGenerator.getInstance("EC").apply {
        initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    val localProfile=NativeSessionStoreProfile("https://wallet.example",subject.getValue("account_ref"),
        subject.getValue("device_ref"),UUID.randomUUID(),signingKey.public.encoded) { true }
    val body=text.replace(field("signer_fingerprint"),localProfile.issuerFingerprint)
    fun localVerifier()=NativeSessionActivation(localProfile,subject,request,envelope,"e".repeat(64),1,"2".repeat(64),{now},{tick})
    fun signed(value: String)=java.security.Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(signingKey.private);update((NativeSessionActivation.DOMAIN+value).toByteArray());sign()
    }
    ok(localVerifier().accept(body.toByteArray(),signed(body)).digest.isNotEmpty())
    for(bad in listOf(body.replace("account-session-only","wallet-owner"),
        body.replaceFirst("{","{\"unexpected\":\"x\","),
        body.replaceFirst("\"session_revision\":1","\"session_revision\":1,\"session_revision\":1"))) {
        deny { localVerifier().accept(bad.toByteArray(),signed(bad)) }
    }
    fun stored(value: String=body, proof: ByteArray=signed(value), req: String=request, env: String=envelope,
        digest: String=NativeSessionEnvelope.digest(NativeSessionActivation.DOMAIN.toByteArray()+value.toByteArray()+proof),
        time: Long=now) = NativeSessionActivation.verifyStored(localProfile,req,env,value.toByteArray(),proof,digest,time)
    stored();checks++
    stored(time=now+3600);checks++ // Historical signing deadline is not session authority.
    deny { stored(req="9".repeat(64)) };deny { stored(env="9".repeat(64)) }
    deny { stored(digest="0".repeat(64)) };deny { stored(time=now-1) }
    deny { stored(proof=ByteArray(64)) };deny { stored(proof=ByteArray(65)) }
    for(bad in listOf(body.replace("account-session-only","wallet-owner"),
        body.replaceFirst("{","{\"unexpected\":\"x\","),
        body.replaceFirst("\"session_revision\":1","\"session_revision\":1,\"session_revision\":1"),
        body.replace("\"session_revision\":1","\"session_revision\":0"),
        body.replace("a".repeat(64),"9".repeat(64)),
        body.replace("https://wallet.example","https://other.example"))) deny { stored(value=bad) }
    val foreign=NativeSessionStoreProfile("https://wallet.example",subject.getValue("account_ref"),
        subject.getValue("device_ref"),UUID.randomUUID(),issuer) { true }
    val localProof=signed(body)
    deny { NativeSessionActivation.verifyStored(foreign,request,envelope,body.toByteArray(),localProof,
        NativeSessionEnvelope.digest(NativeSessionActivation.DOMAIN.toByteArray()+body.toByteArray()+localProof),now) }
    val token=ByteArray(32) { it.toByte() }
    val record=NativePendingRecordEnvelope.pack(request,envelope,token)
    val mac=NativePendingRecordEnvelope.acknowledge(record,request,envelope)
    val expected=javax.crypto.Mac.getInstance("HmacSHA256").run {
        init(javax.crypto.spec.SecretKeySpec(token,"HmacSHA256"));doFinal(("I-MORTAL:NATIVE-SESSION-STORED:V1\n"+envelope).toByteArray())
    }
    ok(mac==Base64.getEncoder().encodeToString(expected))
    deny { NativePendingRecordEnvelope.acknowledge(record,"9".repeat(64),envelope) }
    deny { NativePendingRecordEnvelope.acknowledge(record,request,"9".repeat(64)) }
    deny { NativePendingRecordEnvelope.acknowledge(record+byteArrayOf(0),request,envelope) }
    deny { NativePendingRecordEnvelope.acknowledge(record.copyOf(record.size-1),request,envelope) }
    deny { NativePendingRecordEnvelope.pack(request,envelope,byteArrayOf()) }
    record.fill(0);token.fill(0);expected.fill(0)
    return checks
}
