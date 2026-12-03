package com.imortal.auth

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/** Native-only state; no arbitrary message input. Hardware signing is separate.
 * Ephemeral ECDH is independent of the registered hardware signing key. */
internal class RecipientProofState private constructor(
    private var recipient: KeyPair?, private val request: ByteArray,
    private val fingerprint: String, private val subject: Map<String,String>, private val expiry: Long,
    private val channel: () -> Boolean, private val seconds: () -> Long,
    private val ticks: () -> Long
) : AutoCloseable {
    private var closed = false
    private var attempted = false
    private var completed = false
    private var deliveryAttempted = false
    private var last = seconds()
    private val started = ticks()
    private var lastTick = started
    private var signingPublic: ByteArray? = null
    internal val accountRef: String get() = subject.getValue("account_ref")
    internal val deviceRef: String get() = subject.getValue("device_ref")
    @Synchronized fun checkLive() {
        try {
            check(!closed)
            val now = seconds(); val tick = ticks()
            check(now >= last && now < expiry && tick >= lastTick && tick - started < 60_000_000_000L)
            check(channel())
            val after = seconds(); val afterTick = ticks()
            check(!closed && after >= now && after < expiry && afterTick >= tick && afterTick - started < 60_000_000_000L)
            last = after; lastTick = afterTick
        } catch (_: Exception) { close(); error("Native recipient context unavailable") }
    }
    @Synchronized fun requestBytes(): ByteArray { checkLive(); return request.clone() }
    @Synchronized fun begin(publicSpki: ByteArray): ByteArray {
        check(!attempted); attempted = true
        try {
            checkLive()
            val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(publicSpki))
            // Exact standard P256 SPKI, not a curve selected by an external caller.
            val header = hex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
            check(publicSpki.size == 91 && publicSpki.copyOfRange(0,26).contentEquals(header) && publicSpki[26] == 4.toByte())
            check(publicKey.encoded.contentEquals(publicSpki))
            check(MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(publicSpki), hex(fingerprint)))
            signingPublic = publicSpki.clone()
            return message()
        } catch (_: Exception) { close(); error("Registered recipient signing identity required") }
    }
    @Synchronized fun finish(der: ByteArray): ByteArray {
        check(attempted && !completed); completed = true
        var proof: ByteArray? = null
        try {
            checkLive()
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signingPublic!!))
            check(Signature.getInstance("SHA256withECDSA").run { initVerify(key); update(message()); verify(der) })
            proof = normalize(der); checkLive(); return proof
        } catch (_: Exception) { proof?.fill(0); close(); error("Native recipient proof denied") }
    }
    // Module-only borrowed token. Production wrapper immediately prepares
    // StrongBox record encryption; no public token-returning method exists.
    @Synchronized fun consumeEnvelope(wire: ByteArray, consumer: (ByteArray) -> Unit) {
        check(completed && !deliveryAttempted);deliveryAttempted=true
        var token: ByteArray?=null
        try {
            checkLive();require(wire.size in 1..2048)
            token=NativeSessionEnvelope.decrypt(wire.clone(),request,recipient?.private ?: error("Recipient consumed"))
            check(token.size==32);checkLive();consumer(token);checkLive()
        } catch (_: Exception) { close();error("Native delivery preparation denied") }
        finally { token?.fill(0);recipient=null }
    }
    private fun message() = "I-MORTAL:NATIVE-SESSION-RECIPIENT:V1\n".toByteArray(Charsets.US_ASCII) + request
    @Synchronized override fun close() { closed = true; recipient = null; signingPublic = null }
    override fun toString() = "RecipientProofState [redacted]"
    companion object {
        fun create(subject: Map<String,String>, commit: String, fingerprint: String, expiry: Long,
                   channel: () -> Boolean, seconds: () -> Long = { System.currentTimeMillis()/1000 },
                   ticks: () -> Long = System::nanoTime): RecipientProofState {
            val names = listOf("account_ref","device_ref","grant_ref","session_ref")
            require(subject.size == 4)
            val capturedSubject = subject.toMap()
            require(capturedSubject.keys == names.toSet() && capturedSubject.values.all(::isHex) && isHex(commit) && isHex(fingerprint))
            val now = seconds(); require(now >= 0 && expiry > now && expiry - now <= 60)
            val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            val nonce = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
            // All text fields are restricted hex/base64 constants; canonical key order.
            val context = names.joinToString(",") { "\"$it\":\"${capturedSubject.getValue(it)}\"" }
            val request = ("{\"device_fingerprint\":\"$fingerprint\",\"expires_at\":$expiry," +
                "\"protocol\":\"imortal-native-session-recipient-v1\",\"recipient_nonce\":\"$nonce\"," +
                "\"recipient_spki\":\"${Base64.getEncoder().encodeToString(pair.public.encoded)}\"," +
                "\"session_commit_digest\":\"$commit\",\"subject\":{$context}}").toByteArray(Charsets.US_ASCII)
            return RecipientProofState(pair,request,fingerprint,capturedSubject,expiry,channel,seconds,ticks).also { it.checkLive() }
        }
        private fun isHex(value: String) = value.matches(Regex("^[0-9a-f]{64}$"))
        private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        private fun normalize(der: ByteArray): ByteArray {
            require(der.size in 8..72 && der[0] == 0x30.toByte() && (der[1].toInt() and 255) == der.size - 2)
            var i=2; val output=ByteArray(64)
            for(offset in listOf(0,32)) {
                require(i+2<=der.size && der[i++]==2.toByte()); val length=der[i++].toInt() and 255
                require(length in 1..33 && i+length<=der.size && (der[i].toInt() and 128)==0)
                var start=i; i+=length
                if(length>1 && der[start]==0.toByte()) { require((der[start+1].toInt() and 128)!=0); start++ }
                val size=i-start; require(size<=32 && (start until i).any { der[it]!=0.toByte() })
                der.copyInto(output,offset+32-size,start,i)
            }
            require(i==der.size); return output
        }
    }
}
