package com.imortal.auth

import java.net.URI
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import java.util.UUID

/** Trusted native enrollment inputs. A callback itself is NOT TEE attestation. */
class NativeSessionStoreProfile(val origin: String,val accountRef: String,val deviceRef: String,
    val enrollmentId: UUID,pinnedIssuerSpki: ByteArray,private val currentProtectedContext: () -> Boolean) {
    private val issuerBytes=pinnedIssuerSpki.also { require(it.size==91) }.clone()
    internal val issuer: ByteArray get() = issuerBytes.clone()
    internal val issuerFingerprint: String
    internal val digest: String
    init {
        val uri=URI(origin)
        require(uri.scheme=="https" && uri.host!=null && uri.userInfo==null && uri.rawPath.isEmpty() &&
            uri.rawQuery==null && uri.rawFragment==null && origin=="https://"+uri.rawAuthority &&
            origin.all { it.code in 33..126 && it!='"' && it!='\\' } && valid(accountRef) && valid(deviceRef) && enrollmentId!=UUID(0,0))
        val prefix="3059301306072a8648ce3d020106082a8648ce3d030107034200".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        require(issuerBytes.copyOfRange(0,26).contentEquals(prefix) && issuerBytes[26]==4.toByte())
        val key=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(issuerBytes))
        require(key.encoded.contentEquals(issuerBytes))
        issuerFingerprint=NativeSessionEnvelope.digest(issuerBytes)
        digest=NativeSessionEnvelope.digest(("I-MORTAL:ANDROID-SESSION-STORE:V1\n$origin\n$accountRef\n$deviceRef\n$enrollmentId\n$issuerFingerprint").toByteArray(Charsets.US_ASCII))
    }
    internal fun check() { check(currentProtectedContext()) { "Current protected native context required" } }
    internal fun subject(value: Map<String,String>): Map<String,String> {
        val names=listOf("account_ref","device_ref","grant_ref","session_ref")
        require(value.size==names.size)
        val snapshot=names.associateWith { name -> requireNotNull(value[name]).also { require(valid(it)) } }
        require(snapshot["account_ref"]==accountRef && snapshot["device_ref"]==deviceRef)
        return snapshot
    }
    override fun toString()="NativeSessionStoreProfile [redacted]"
    internal companion object { fun valid(value: String)=value.matches(Regex("^[0-9a-f]{64}$")) }
}
