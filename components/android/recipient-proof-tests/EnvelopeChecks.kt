package com.imortal.auth

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.ECGenParameterSpec
import java.util.Base64

fun envelopeChecks(path: String): Int {
    val lines=Files.readAllLines(Path.of(path)).map { Base64.getDecoder().decode(it) }
    val request=lines[0];val wire=lines[1];val token=lines[2]
    val key=KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(lines[3]))
    var checks=0
    fun deny(bytes: ByteArray,context: ByteArray=request) {
        try { NativeSessionEnvelope.decrypt(bytes,context,key) } catch (_: Exception) { checks++;return }
        error("Unsafe envelope accepted")
    }
    val decrypted=NativeSessionEnvelope.decrypt(wire,request,key)
    check(decrypted.contentEquals(token));decrypted.fill(0);checks++
    deny(byteArrayOf());deny(ByteArray(2049));deny(wire+byteArrayOf(10))
    deny(wire,request+byteArrayOf(0));deny(wire+byteArrayOf(0xff.toByte()))
    val text=wire.toString(Charsets.US_ASCII)
    deny(text.replace("imortal-native-session-envelope-v1","imortal-native-session-envelope-v2").toByteArray())
    deny(text.replace("{\"ciphertext\":","{\"extra\":\"x\",\"ciphertext\":").toByteArray())
    deny(text.replace("\"nonce\":","\"nonce\":\"AAAAAAAAAAAAAAAA\",\"nonce\":").toByteArray())
    deny(text.replace("\"nonce\":\"","\"nonce\":\"!").toByteArray())
    val at=text.indexOf("\"ciphertext\":\"")+14
    val tampered=wire.clone();tampered[at]=(if(tampered[at]==65.toByte())66 else 65).toByte();deny(tampered)
    val other=KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    try { NativeSessionEnvelope.decrypt(wire,request,other.private) } catch (_: Exception) { checks++;return checks }
    error("Foreign ephemeral key accepted")
}

// Test-only sender: exercises failure cleanup after authenticated decryption.
fun sealForTest(request: ByteArray): ByteArray {
    val encoder=Base64.getEncoder()
    val recipientText=Regex("\"recipient_spki\":\"([A-Za-z0-9+/=]+)\"").find(request.toString(Charsets.US_ASCII))!!.groupValues[1]
    val recipient=KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(Base64.getDecoder().decode(recipientText)))
    val sender=KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val shared=javax.crypto.KeyAgreement.getInstance("ECDH").run { init(sender.private);doPhase(recipient,true);generateSecret() }
    val hash=NativeSessionEnvelope.digest(request)
    fun mac(key: ByteArray,data: ByteArray)=javax.crypto.Mac.getInstance("HmacSHA256").run { init(javax.crypto.spec.SecretKeySpec(key,"HmacSHA256"));doFinal(data) }
    val prk=mac(hash.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),shared)
    val derived=mac(prk,"I-MORTAL:NATIVE-SESSION-TOKEN:V1\u0000".toByteArray()+byteArrayOf(1))
    val spki=encoder.encodeToString(sender.public.encoded)
    val nonce=ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
    val header="{\"protocol\":\"imortal-native-session-envelope-v1\",\"request_digest\":\"$hash\",\"sender_spki\":\"$spki\"}".toByteArray()
    val ciphertext=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").run {
        init(javax.crypto.Cipher.ENCRYPT_MODE,javax.crypto.spec.SecretKeySpec(derived,"AES"),javax.crypto.spec.GCMParameterSpec(128,nonce))
        updateAAD(header);doFinal(ByteArray(32) { it.toByte() })
    }
    shared.fill(0);prk.fill(0);derived.fill(0)
    return "{\"ciphertext\":\"${encoder.encodeToString(ciphertext)}\",\"nonce\":\"${encoder.encodeToString(nonce)}\",\"protocol\":\"imortal-native-session-envelope-v1\",\"request_digest\":\"$hash\",\"sender_spki\":\"$spki\"}".toByteArray()
}
