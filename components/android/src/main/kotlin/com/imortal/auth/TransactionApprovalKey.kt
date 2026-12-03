package com.imortal.auth

import android.content.Context
import java.nio.channels.FileChannel
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/** Independent approval key; never reuse the registration/wallet owner key.
 * The host must verify a separate enrollment challenge before key creation.
 * StrongBox is mandatory: the frozen policy has no approved TEE fallback.
 * Server completion still requires independent attestation and possession checks.
 */
class TransactionApprovalKey(approvalId: UUID, context: Context? = null) {
    init { require(approvalId != UUID(0L, 0L)) { "Approval identity required" } }
    private val enrollmentContext = context?.applicationContext
    private val alias = "imortal.trading.approval.$approvalId"
    // Constructing a descriptor must not open native key state before admission.
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    data class PublicIdentity(val keyAlias: String, val publicKeySpki: ByteArray,
                              val attestationChain: List<ByteArray>,
                              val algorithm: String = "ECDSA-P256-SHA256-P1363")

    /** Run on the registering Android device. Private key material never leaves
     * Android Keystore; no private-key encoding or software fallback is used.
     */
    fun createForAuthorizedEnrollment(attestationChallenge: ByteArray): PublicIdentity {
        DeviceOperationAdmission.requireEnrollment()
        check(android.os.Build.VERSION.SDK_INT >= 31) { "Verified StrongBox metadata required" }
        require(attestationChallenge.size == 32) { "Expected server-issued 256-bit challenge" }
        val nativeContext = enrollmentContext ?: error("Native enrollment context required for atomic reservation")
        check(!store.containsAlias(alias)) { "Existing approval identity must not be replaced" }
        FileChannel.open(nativeContext.noBackupFilesDir.toPath().resolve("$alias.reserved"),
            setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { it.force(true) }
        check(!store.containsAlias(alias)) { "Existing approval identity must not be replaced" }
        // Never delete an uncertain approval key or its reservation automatically.
        run {
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            generator.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(true)
                .setAttestationChallenge(attestationChallenge.clone())
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .build())
            val pair = generator.generateKeyPair()
            val certificates = store.getCertificateChain(alias)
            check(certificates != null && certificates.size >= 2) { "Hardware attestation chain unavailable" }
            return PublicIdentity(alias, pair.public.encoded, certificates.map { it.encoded })
        }
    }

    /** Pass this operation to BiometricPrompt.CryptoObject. Only after the
     * authenticated callback should the host update/sign the exact canonical
     * server challenge. Verify/consume that challenge independently on the server.
     */
    fun preparePossessionProof(): Signature {
        TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
        return Signature.getInstance("SHA256withECDSA").apply {
            initSign(checkedSigningKey())
        }
    }

    // Validate metadata on every use, including pre-existing aliases. Never
    // encode/export the private key or accept a software/TEE fallback.
    private fun checkedSigningKey(): java.security.PrivateKey {
        check(android.os.Build.VERSION.SDK_INT >= 31) { "Verified StrongBox metadata required" }
        val key = store.getKey(alias, null) as? java.security.PrivateKey
            ?: error("Enrolled approval key unavailable")
        check(key.algorithm == KeyProperties.KEY_ALGORITHM_EC) { "EC approval identity required" }
        val info = java.security.KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            .getKeySpec(key, android.security.keystore.KeyInfo::class.java)
        check(info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX && info.keySize == 256 &&
            info.origin == KeyProperties.ORIGIN_GENERATED && info.purposes == KeyProperties.PURPOSE_SIGN &&
            info.digests.toSet() == setOf(KeyProperties.DIGEST_SHA256) && info.isUserAuthenticationRequired &&
            info.userAuthenticationValidityDurationSeconds <= 0 &&
            info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG && info.isInvalidatedByBiometricEnrollment)
            { "Approval signing policy mismatch" }
        return key
    }

    /** Convert the authenticated Signature.sign() result to the server's
     * explicitly approved 64-byte IEEE P1363 representation. */
    fun normalizeProof(der: ByteArray): ByteArray {
        require(der.size in 8..72 && der[0].toInt() == 0x30 &&
            (der[1].toInt() and 255) == der.size - 2)
        var index = 2
        val output = ByteArray(64)
        for (offset in listOf(0, 32)) {
            require(index + 2 <= der.size && der[index++].toInt() == 2)
            val length = der[index++].toInt() and 255
            require(length in 1..33 && index + length <= der.size && (der[index].toInt() and 128) == 0)
            var start = index
            index += length
            if (length > 1 && der[start].toInt() == 0) {
                require((der[start + 1].toInt() and 128) != 0)
                start++
            }
            val size = index - start
            require(size <= 32 && (start until index).any { der[it].toInt() != 0 })
            der.copyInto(output, offset + 32 - size, start, index)
        }
        require(index == der.size)
        return output
    }
}
