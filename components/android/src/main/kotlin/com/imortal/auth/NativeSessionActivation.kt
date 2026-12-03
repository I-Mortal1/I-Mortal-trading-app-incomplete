package com.imortal.auth

import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.atomic.AtomicBoolean

/** Internal issuer assertion verifier, never a token or wallet authority. */
internal class NativeSessionActivation(private val profile: NativeSessionStoreProfile,
    subject: Map<String,String>,private val request: String,private val envelope: String,
    private val commit: String,private val revision: Long,internal val nonce: String,
    private val seconds: () -> Long = { System.currentTimeMillis()/1000 },
    private val ticks: () -> Long = System::nanoTime) {
    private val subject=profile.subject(subject)
    private val used=AtomicBoolean(false)
    private val failed=AtomicBoolean(false)
    private val created=seconds();private val started=ticks()
    private var last=created;private var lastTick=started
    init { require(listOf(request,envelope,commit,nonce).all(NativeSessionStoreProfile::valid) && revision>0 && created>=0);checkLive() }
    internal data class Verified(val digest: String,val expiresAt: Long) { override fun toString()="VerifiedNativeActivation [redacted]" }
    @Synchronized fun checkLive() {
        try {
            check(!failed.get())
            val now=seconds();val tick=ticks()
            require(now>=last && now-created in 0..59 && tick>=lastTick && tick-started in 0 until 60_000_000_000L)
            profile.check()
            val after=seconds();val afterTick=ticks()
            require(after>=now && after>=last && after-created in 0..59 && afterTick>=tick && afterTick>=lastTick && afterTick-started in 0 until 60_000_000_000L)
            check(!failed.get());last=after;lastTick=afterTick
        } catch (_: Exception) { failed.set(true);error("Native activation context unavailable") }
    }
    fun requestBytes(): ByteArray {
        check(!used.get());checkLive()
        return ("{\"envelope_digest\":\"$envelope\",\"native_nonce\":\"$nonce\",\"protocol\":\"imortal-native-activation-request-v1\","+
            "\"request_digest\":\"$request\",\"subject\":${subjectJson()}}").toByteArray(Charsets.US_ASCII)
    }
    @Synchronized fun accept(payload: ByteArray,signature: ByteArray): Verified {
        require(payload.size in 1..4096 && signature.size==64) { "Native session activation denied or uncertain" }
        check(used.compareAndSet(false,true))
        try {
            checkLive();require(payload.size in 1..4096 && signature.size==64)
            val bytes=payload.clone();val proof=signature.clone()
            require(bytes.all { it.toInt() in 0..127 })
            val message=DOMAIN.toByteArray(Charsets.US_ASCII)+bytes
            val issuer=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(profile.issuer))
            require(Signature.getInstance("SHA256withECDSA").run { initVerify(issuer);update(message);verify(der(proof)) })
            val text=bytes.toString(Charsets.US_ASCII)
            val delivery=Regex("\"delivery_commit_digest\":\"([0-9a-f]{64})\"").find(text)?.groupValues?.get(1) ?: error("Missing delivery")
            fun number(name: String)=Regex("\"$name\":([0-9]{1,19})(?=[,}])").find(text)?.groupValues?.get(1)?.toLong() ?: error("Missing time")
            val issued=number("issued_at");val expires=number("expires_at");val now=seconds()
            require(issued>=created && issued<=now && expires>now && expires>issued && expires-issued<=30 && expires-created<=60)
            val expected="{\"audience\":\"${profile.origin}\",\"delivery_commit_digest\":\"$delivery\",\"envelope_digest\":\"$envelope\","+
                "\"expires_at\":$expires,\"issued_at\":$issued,\"native_nonce\":\"$nonce\",\"protocol\":\"imortal-native-session-activation-v1\","+
                "\"request_digest\":\"$request\",\"scope\":\"account-session-only\",\"session_commit_digest\":\"$commit\",\"session_revision\":$revision,"+
                "\"signer_fingerprint\":\"${profile.issuerFingerprint}\",\"subject\":${subjectJson()}}"
            require(bytes.contentEquals(expected.toByteArray(Charsets.US_ASCII)))
            checkLive();require(seconds()<expires)
            return Verified(NativeSessionEnvelope.digest(message+proof),expires)
        } catch (_: Exception) { error("Native session activation denied or uncertain") }
    }
    private fun subjectJson()=subject.toSortedMap().entries.joinToString(",","{","}") { "\"${it.key}\":\"${it.value}\"" }
    override fun toString()="NativeSessionActivation [redacted]"
    companion object {
        const val DOMAIN="I-MORTAL:NATIVE-SESSION-ACTIVATION:V1\n"
        /** Integrity check for a previously promoted receipt. Its short signing
         * deadline is NOT the account lifetime; current server validation remains
         * mandatory. This returns no access grant and cannot promote a record. */
        fun verifyStored(profile: NativeSessionStoreProfile, request: String, envelope: String,
            payload: ByteArray, signature: ByteArray, digest: String, now: Long) {
            try {
                profile.check()
                require(now>=0 && NativeSessionStoreProfile.valid(request) && NativeSessionStoreProfile.valid(envelope) &&
                    NativeSessionStoreProfile.valid(digest) && payload.size in 1..4096 && signature.size==64)
                val bytes=payload.clone();val proof=signature.clone()
                require(bytes.all { it.toInt() in 0..127 })
                val message=DOMAIN.toByteArray(Charsets.US_ASCII)+bytes
                val issuer=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(profile.issuer))
                require(Signature.getInstance("SHA256withECDSA").run { initVerify(issuer);update(message);verify(der(proof)) })
                require(NativeSessionEnvelope.digest(message+proof)==digest)
                val text=bytes.toString(Charsets.US_ASCII)
                fun field(name: String)=Regex("\"$name\":\"([0-9a-f]{64})\"").find(text)?.groupValues?.get(1) ?: error("Missing field")
                fun number(name: String)=Regex("\"$name\":([0-9]{1,19})(?=[,}])").find(text)?.groupValues?.get(1)?.toLong() ?: error("Missing number")
                val subject=profile.subject(listOf("account_ref","device_ref","session_ref","grant_ref").associateWith(::field))
                val subjectText=subject.toSortedMap().entries.joinToString(",","{","}") { "\"${it.key}\":\"${it.value}\"" }
                val issued=number("issued_at");val expires=number("expires_at");val revision=number("session_revision")
                require(issued<=now && expires>issued && expires-issued<=30 && revision>0)
                val expected="{\"audience\":\"${profile.origin}\",\"delivery_commit_digest\":\"${field("delivery_commit_digest")}\",\"envelope_digest\":\"$envelope\","+
                    "\"expires_at\":$expires,\"issued_at\":$issued,\"native_nonce\":\"${field("native_nonce")}\",\"protocol\":\"imortal-native-session-activation-v1\","+
                    "\"request_digest\":\"$request\",\"scope\":\"account-session-only\",\"session_commit_digest\":\"${field("session_commit_digest")}\",\"session_revision\":$revision,"+
                    "\"signer_fingerprint\":\"${profile.issuerFingerprint}\",\"subject\":$subjectText}"
                require(bytes.contentEquals(expected.toByteArray(Charsets.US_ASCII)))
                profile.check()
            } catch (_: Exception) { error("Stored native activation unavailable") }
        }
        private fun der(raw: ByteArray): ByteArray {
            require(raw.size==64)
            val r=java.math.BigInteger(1,raw.copyOfRange(0,32)).toByteArray()
            val s=java.math.BigInteger(1,raw.copyOfRange(32,64)).toByteArray()
            return byteArrayOf(0x30,(r.size+s.size+4).toByte(),2,r.size.toByte())+r+byteArrayOf(2,s.size.toByte())+s
        }
    }
}
