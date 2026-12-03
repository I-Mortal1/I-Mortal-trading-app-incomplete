package com.imortal.auth

import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import java.util.UUID

fun replacementEvidenceChecks(path: String): Int {
    // Software test issuer only, never a real enrollment or account.
    val vector=Files.readAllLines(Path.of(path)).map { Base64.getDecoder().decode(it) }
    val signer=java.security.KeyPairGenerator.getInstance("EC").apply {
        initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    var allowed=true;var checks=0
    val profile=NativeSessionStoreProfile("https://wallet.example","a".repeat(64),"b".repeat(64),UUID.randomUUID(),signer.public.encoded) { allowed }
    fun field(text: String,name: String)=Regex("\"$name\":\"([^\"]+)\"").find(text)!!.groupValues[1]
    fun change(text: String,name: String,value: String)=text.replace(Regex("\"$name\":\"[^\"]+\""),"\"$name\":\"$value\"")
    fun number(text: String,name: String,value: Long)=text.replace(Regex("\"$name\":[0-9]+"),"\"$name\":$value")
    val old=change(vector[1].toString(Charsets.US_ASCII),"signer_fingerprint",profile.issuerFingerprint)
    var next=old
    for(name in listOf("request_digest","envelope_digest","delivery_commit_digest","session_commit_digest","native_nonce"))
        next=change(next,name,NativeSessionEnvelope.digest(("replacement:"+name).toByteArray()))
    next=number(number(number(next,"session_revision",2),"issued_at",1700000005),"expires_at",1700000035)
    fun receipt(text: String): NativeSessionReplacementEvidence.Receipt {
        val payload=text.toByteArray(Charsets.US_ASCII)
        val message=NativeSessionActivation.DOMAIN.toByteArray(Charsets.US_ASCII)+payload
        val signature=java.security.Signature.getInstance("SHA256withECDSAinP1363Format").run { initSign(signer.private);update(message);sign() }
        return NativeSessionReplacementEvidence.Receipt(field(text,"request_digest"),field(text,"envelope_digest"),payload,signature,NativeSessionEnvelope.digest(message+signature))
    }
    fun verify(a: String=old,b: String=next,now: Long=1700000010)=NativeSessionReplacementEvidence.verify(profile,receipt(a),receipt(b),now)
    fun deny(call: () -> Unit) {
        try { call() } catch(e: Exception) { check(e.message=="Native replacement evidence denied");checks++;return }
        error("Unsafe replacement accepted")
    }
    verify();checks++
    deny { verify(b=old) }
    for(name in listOf("request_digest","envelope_digest","delivery_commit_digest","session_commit_digest","native_nonce"))
        deny { verify(b=change(next,name,field(old,name))) }
    for(name in listOf("account_ref","device_ref","session_ref","grant_ref")) deny { verify(b=change(next,name,"9".repeat(64))) }
    for(revision in listOf(0L,1L,3L,Long.MAX_VALUE)) deny { verify(b=number(next,"session_revision",revision)) }
    deny { verify(a=number(old,"session_revision",Long.MAX_VALUE)) }
    deny { verify(b=number(number(next,"issued_at",1699999999),"expires_at",1700000029)) }
    deny { verify(now=1700000004) };deny { verify(now=1700000035) }
    verify(b=number(number(next,"issued_at",1700000031),"expires_at",1700000061),now=1700000040);checks++
    allowed=false;deny { verify() };allowed=true
    val bad=receipt(next);bad.signature[0]=(bad.signature[0].toInt() xor 1).toByte()
    deny { NativeSessionReplacementEvidence.verify(profile,receipt(old),bad,1700000010) }
    check(!receipt(next).toString().contains(field(next,"request_digest")));checks++
    return checks
}
