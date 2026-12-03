package com.imortal.auth

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Collections

/** I_Mortal PUBLIC syntax candidate, never attestation or signing authority. */
internal class AuthenticationEnrollmentCandidate private constructor(values: Map<String,String>) {
    val kind = "unverified-authentication-enrollment-candidate"
    val record: Map<String,String> = Collections.unmodifiableMap(HashMap(values))
    companion object {
        private const val ID="([A-Za-z0-9_-]{1,64})"
        private val wirePattern=Regex("\\A\\{\"account\":\""+ID+"\",\"authentication_fingerprint\":\"([a-f0-9]{64})\",\"authority_epoch\":\"([1-9][0-9]{0,15})\",\"device\":\""+ID+
            "\",\"key_version\":\""+ID+"\",\"original_fingerprint\":\"([a-f0-9]{64})\",\"protocol\":\"imortal-authentication-enrollment-v2\",\"public_spki\":\"([A-Za-z0-9_-]{122})\",\"role\":\"account_authentication\",\"scope\":\"(treasury/[A-Za-z0-9_/-]{1,340})\",\"tenant\":\""+ID+"\"\\}\\z")
        fun parse(wire: ByteArray): AuthenticationEnrollmentCandidate {
            try {
                require(wire.size in 1..4096)
                val text=Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(wire.clone())).toString()
                val m=wirePattern.matchEntire(text) ?: error("invalid")
                fun g(i:Int)=m.groupValues[i]
                val account=g(1);val fingerprint=g(2);val epoch=g(3);val device=g(4)
                val version=g(5);val original=g(6);val encoded=g(7);val scope=g(8);val tenant=g(9)
                require(epoch.toLong()<=9007199254740991L && original!="0".repeat(64) && original!=fingerprint)
                require(scope=="treasury/$tenant/$account/account_authentication/$device/$version")
                val spki=Base64.getUrlDecoder().decode(encoded)
                fun hex(bytes:ByteArray)=bytes.joinToString(""){"%02x".format(it.toInt() and 255)}
                require(spki.size==91 && hex(spki.copyOfRange(0,27))=="3059301306072a8648ce3d020106082a8648ce3d03010703420004")
                require(Base64.getUrlEncoder().withoutPadding().encodeToString(spki)==encoded)
                require(hex(MessageDigest.getInstance("SHA-256").digest(spki))==fingerprint)
                val key=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey
                require(key.encoded.contentEquals(spki))
                // Some providers defer point validation: enforce the P-256 curve here.
                val p=BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",16)
                val b=BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",16)
                val x=key.w.affineX;val y=key.w.affineY
                require(x.signum()>=0 && y.signum()>=0 && x<p && y<p)
                require(y.multiply(y).mod(p)==x.multiply(x).multiply(x).subtract(x.multiply(BigInteger.valueOf(3))).add(b).mod(p))
                return AuthenticationEnrollmentCandidate(mapOf("account" to account,"authentication_fingerprint" to fingerprint,
                    "authority_epoch" to epoch,"device" to device,"key_version" to version,"original_fingerprint" to original,
                    "protocol" to "imortal-authentication-enrollment-v2","public_spki" to encoded,"role" to "account_authentication",
                    "scope" to scope,"tenant" to tenant))
            } catch (_: Exception) { error("AUTHENTICATION_ENROLLMENT_INVALID") }
        }
    }
}
