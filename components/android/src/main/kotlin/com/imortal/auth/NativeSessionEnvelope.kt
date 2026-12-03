package com.imortal.auth

import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Native internal cryptographic primitive. Not a storage/activation authority.
 * Wire must be canonical ASCII from the protected service; no permissive JSON. */
internal object NativeSessionEnvelope {
    private val pattern=Regex("\\A\\{\"ciphertext\":\"([A-Za-z0-9+/=]+)\",\"nonce\":\"([A-Za-z0-9+/=]+)\",\"protocol\":\"imortal-native-session-envelope-v1\",\"request_digest\":\"([0-9a-f]{64})\",\"sender_spki\":\"([A-Za-z0-9+/=]+)\"}\\z")
    fun digest(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    fun decrypt(wire: ByteArray,request: ByteArray,privateKey: PrivateKey): ByteArray {
        var shared: ByteArray?=null;var prk: ByteArray?=null;var derived: ByteArray?=null
        try {
            require(wire.size in 1..2048 && wire.all { it.toInt() in 0..127 })
            val groups=pattern.matchEntire(wire.toString(Charsets.US_ASCII))?.groupValues ?: error("Invalid envelope")
            val ciphertext=decode(groups[1],48);val nonce=decode(groups[2],12)
            val requestDigest=digest(request);require(groups[3]==requestDigest)
            val spki=decode(groups[4],91)
            val prefix=hex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
            require(spki.copyOfRange(0,26).contentEquals(prefix) && spki[26]==4.toByte())
            val sender=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
            require(sender.encoded.contentEquals(spki))
            shared=KeyAgreement.getInstance("ECDH").run { init(privateKey);doPhase(sender,true);generateSecret() }
            require(shared.size==32)
            prk=hmac(hex(requestDigest),shared)
            derived=hmac(prk,"I-MORTAL:NATIVE-SESSION-TOKEN:V1\u0000".toByteArray(Charsets.US_ASCII)+byteArrayOf(1))
            val header="{\"protocol\":\"imortal-native-session-envelope-v1\",\"request_digest\":\"$requestDigest\",\"sender_spki\":\"${groups[4]}\"}".toByteArray(Charsets.US_ASCII)
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE,SecretKeySpec(derived,"AES"),GCMParameterSpec(128,nonce))
                updateAAD(header);doFinal(ciphertext)
            }
        } catch (_: Exception) { error("Native session envelope denied") }
        finally { shared?.fill(0);prk?.fill(0);derived?.fill(0) }
    }
    private fun decode(value: String,size: Int): ByteArray = Base64.getDecoder().decode(value).also {
        require(it.size==size && Base64.getEncoder().encodeToString(it)==value)
    }
    private fun hex(value: String)=value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun hmac(key: ByteArray,data: ByteArray)=Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key,"HmacSHA256"));doFinal(data) }
}
