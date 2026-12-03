package com.imortal.auth

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

fun main(args: Array<String>) {
    var checks=0
    fun assertTrue(ok: Boolean) { check(ok);checks++ }
    fun deny(action: () -> Unit) { try { action() } catch (_: Exception) { checks++;return };error("Unsafe recipient proof accepted") }
    val identity=KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val fingerprint=MessageDigest.getInstance("SHA-256").digest(identity.public.encoded).joinToString("") { "%02x".format(it) }
    val subject=mapOf("account_ref" to "1".repeat(64),"device_ref" to "2".repeat(64),"grant_ref" to "3".repeat(64),"session_ref" to "4".repeat(64))
    var now=1700000000L; var tick=100L; var channel=true
    fun state(fp: String=fingerprint) = RecipientProofState.create(subject,"e".repeat(64),fp,now+60,{channel},{now},{tick})
    fun sign(message: ByteArray)=Signature.getInstance("SHA256withECDSA").run { initSign(identity.private);update(message);sign() }
    state().use { s ->
        val request=s.requestBytes();val message=s.begin(identity.public.encoded)
        assertTrue(message.contentEquals("I-MORTAL:NATIVE-SESSION-RECIPIENT:V1\n".toByteArray()+request))
        val proof=s.finish(sign(message));assertTrue(proof.size==64)
        if(args.isNotEmpty()) {
            val encoder=java.util.Base64.getEncoder()
            java.nio.file.Files.writeString(java.nio.file.Path.of(args[0]),
                encoder.encodeToString(request)+"\n"+encoder.encodeToString(identity.public.encoded)+"\n"+encoder.encodeToString(proof)+"\n")
            println("PUBLIC_PROOF_READY")
            val wire=java.util.Base64.getDecoder().decode(readln())
            var borrowed: ByteArray?=null
            s.consumeEnvelope(wire) { token -> borrowed=token;assertTrue(token.contentEquals(ByteArray(32) { it.toByte() })) }
            assertTrue(borrowed!!.all { it==0.toByte() })
            deny { s.consumeEnvelope(wire) { error("Replayed token exposed") } }
        }
        deny { s.begin(identity.public.encoded) };deny { s.finish(sign(message)) }
        val text=request.toString(Charsets.US_ASCII)
        assertTrue(text.startsWith("{\"device_fingerprint\":") && text.contains("\"subject\":{\"account_ref\":"))
        assertTrue(!s.toString().contains(fingerprint))
        val copy=s.requestBytes();copy.fill(0);assertTrue(s.requestBytes().contentEquals(request))
    }
    state("f".repeat(64)).use { s -> deny { s.begin(identity.public.encoded) };deny { s.requestBytes() } }
    state().use { s -> s.begin(identity.public.encoded);deny { s.finish(byteArrayOf(1)) };deny { s.requestBytes() } }
    state().use { s -> val message=s.begin(identity.public.encoded);message[0]=0;deny { s.finish(sign(message)) } }
    state().use { s -> val message=s.begin(identity.public.encoded);s.close();deny { s.finish(sign(message)) } }
    state().use { s -> now+=60;deny { s.requestBytes() };now-=60;deny { s.requestBytes() } }
    state().use { s -> now--;deny { s.begin(identity.public.encoded) };now++;deny { s.requestBytes() } }
    state().use { s -> tick--;deny { s.requestBytes() };tick++;deny { s.requestBytes() } }
    state().use { s -> tick+=60_000_000_000L;deny { s.requestBytes() };tick-=60_000_000_000L;deny { s.requestBytes() } }
    state().use { s -> channel=false;deny { s.requestBytes() };channel=true;deny { s.requestBytes() } }
    state().use { s -> val message=s.begin(identity.public.encoded);channel=false;deny { s.finish(sign(message)) };channel=true }
    state().use { s -> deny { s.finish(byteArrayOf(1)) } }
    deny { RecipientProofState.create(subject,"bad",fingerprint,now+60,{true},{now},{tick}) }
    deny { RecipientProofState.create(subject+mapOf("extra" to "a".repeat(64)),"e".repeat(64),fingerprint,now+60,{true},{now},{tick}) }
    deny { RecipientProofState.create(subject,"e".repeat(64),fingerprint,now,{true},{now},{tick}) }
    deny { RecipientProofState.create(subject,"e".repeat(64),fingerprint,now+61,{true},{now},{tick}) }
    val other=KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
    state().use { s -> deny { s.begin(other.public.encoded) } }
    state().use { s ->
        val bytes=identity.public.encoded;val message=s.begin(bytes);bytes.fill(0)
        assertTrue(s.finish(sign(message)).size==64)
    }
    for(mode in listOf("storage-failure","revoked-channel")) {
        state().use { s ->
            val request=s.requestBytes();s.finish(sign(s.begin(identity.public.encoded)))
            val wire=sealForTest(request);var borrowed: ByteArray?=null
            deny { s.consumeEnvelope(wire) { token ->
                borrowed=token
                if(mode=="storage-failure")error("Synthetic storage unavailable")
                channel=false
            } }
            channel=true;assertTrue(borrowed!!.all { it==0.toByte() });deny { s.requestBytes() }
        }
    }
    state().use { s -> deny { s.consumeEnvelope(byteArrayOf()) { error("Unsigned token exposed") } } }
    checks+=transactionGuardChecks()
    if(args.size>=2) checks+=envelopeChecks(args[1])
    if(args.size>=3) { checks+=activationChecks(args[2]);checks+=replacementEvidenceChecks(args[2]) }
    println("Passed $checks native recipient state checks. Software P256 only; no Android hardware or account activation.")
}
