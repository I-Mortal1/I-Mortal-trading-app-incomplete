package com.imortal.auth

import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/** Offline JDK checks using explicitly synthetic software keys. No Android
 * hardware assertion, biometric assertion, real token or account is involved. */
fun main() {
    var checks = 0
    fun denied(block: () -> Unit) {
        try { block() } catch (_: IllegalArgumentException) { checks++; return }
        catch (_: java.security.GeneralSecurityException) { checks++; return }
        error("Invalid envelope accepted")
    }
    val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    val other = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    val context = "synthetic-device-a".toByteArray()
    val plain = "synthetic-session-record".toByteArray()
    fun protect(): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key); cipher.updateAAD(context)
        return SessionRecordEnvelope.pack(cipher.iv, cipher.doFinal(plain))
    }
    fun recover(envelope: ByteArray, wrongKey: Boolean = false, aad: ByteArray = context): ByteArray {
        val (iv, encrypted) = SessionRecordEnvelope.unpack(envelope)
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, if (wrongKey) other else key, GCMParameterSpec(128, iv))
            updateAAD(aad); doFinal(encrypted)
        }
    }
    val envelope = protect()
    check(recover(envelope).contentEquals(plain)); checks++
    check(!envelope.contentEquals(protect())); checks++
    denied { recover(envelope, wrongKey = true) }
    denied { recover(envelope, aad = "synthetic-device-b".toByteArray()) }
    for (at in listOf(0, 8, 20, envelope.size - 1)) {
        val bad = envelope.clone(); bad[at] = (bad[at].toInt() xor 1).toByte()
        denied { recover(bad) }
    }
    for (size in listOf(0, 8, 36, 16421)) denied { SessionRecordEnvelope.unpack(ByteArray(size)) }
    denied { SessionRecordEnvelope.pack(ByteArray(11), ByteArray(17)) }
    denied { SessionRecordEnvelope.pack(ByteArray(12), ByteArray(16)) }
    denied { SessionRecordEnvelope.pack(ByteArray(12), ByteArray(16401)) }
    val max = SessionRecordEnvelope.pack(ByteArray(12), ByteArray(16400))
    check(SessionRecordEnvelope.unpack(max).second.size == 16400); checks++
    val (iv, body) = SessionRecordEnvelope.unpack(envelope)
    iv.fill(0); body.fill(0)
    check(recover(envelope).contentEquals(plain)); checks++
    // Detached buffers must survive caller mutation after parsing.
    val caller = envelope.clone()
    val (capturedIv, capturedBody) = SessionRecordEnvelope.unpack(caller)
    caller.fill(0)
    val restored = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, capturedIv))
        updateAAD(context); doFinal(capturedBody)
    }
    check(restored.contentEquals(plain)); checks++
    restored.fill(0)
    plain.fill(0)
    println("Passed $checks Android session-envelope checks with synthetic JDK keys only.")
}
