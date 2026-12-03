package com.imortal.auth

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.nio.channels.FileChannel
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID

/** Candidate StrongBox key agreement root dedicated to one registration. */
internal class RegistrationEncryptionRoot(context: Context, registrationId: UUID) {
    init { require(registrationId != UUID(0L, 0L)) { "REGISTRATION_ID_REQUIRED" } }

    private val context = context.applicationContext
    private val alias = "imortal.registration.encryption-root.v1.$registrationId"
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    internal data class PublicEvidence(val publicKeySpki: ByteArray, val attestationChain: List<ByteArray>)

    internal fun provisionForAuthorizedEnrollment(attestationChallenge: ByteArray): PublicEvidence {
        DeviceOperationAdmission.requireEnrollment()
        requireStrongBox()
        require(attestationChallenge.size == 32) { "REGISTRATION_ATTESTATION_CHALLENGE_REQUIRED" }
        val challenge = attestationChallenge.clone()
        check(!store.containsAlias(alias)) { "REGISTRATION_ENCRYPTION_ROOT_READBACK_REQUIRED" }

        // Reserve the name before invoking the hardware. Keep the marker if
        // the outcome is uncertain so retries cannot replace an existing key.
        val marker = context.noBackupFilesDir.toPath().resolve("$alias.reserved")
        val permissions = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        FileChannel.open(marker, setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS), permissions).use { it.force(true) }
        check(!store.containsAlias(alias)) { "REGISTRATION_ENCRYPTION_ROOT_READBACK_REQUIRED" }

        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        generator.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_AGREE_KEY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setIsStrongBoxBacked(true)
            .setAttestationChallenge(challenge)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build())
        generator.generateKeyPair()
        return readPublicEvidence()
    }

    internal fun readBackForAuthorizedEnrollment(): PublicEvidence {
        DeviceOperationAdmission.requireEnrollment()
        requireStrongBox()
        return readPublicEvidence()
    }

    private fun requireStrongBox() {
        check(Build.VERSION.SDK_INT >= 31 &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            "REGISTRATION_STRONGBOX_REQUIRED"
        }
    }

    private fun readPublicEvidence(): PublicEvidence {
        val key = store.getKey(alias, null) as? PrivateKey ?: error("REGISTRATION_ENCRYPTION_ROOT_UNAVAILABLE")
        check(key.algorithm == KeyProperties.KEY_ALGORITHM_EC) { "REGISTRATION_ENCRYPTION_ROOT_POLICY_MISMATCH" }
        val factory = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val info = factory.getKeySpec(key, KeyInfo::class.java)
        check(info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX &&
            info.origin == KeyProperties.ORIGIN_GENERATED && info.keySize == 256 &&
            info.purposes == KeyProperties.PURPOSE_AGREE_KEY &&
            info.isUserAuthenticationRequired && info.userAuthenticationValidityDurationSeconds <= 0 &&
            info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG &&
            info.isInvalidatedByBiometricEnrollment) { "REGISTRATION_ENCRYPTION_ROOT_POLICY_MISMATCH" }

        val chain = store.getCertificateChain(alias) ?: error("REGISTRATION_ATTESTATION_CHAIN_REQUIRED")
        check(chain.size >= 2) { "REGISTRATION_ATTESTATION_CHAIN_REQUIRED" }
        return PublicEvidence(chain[0].publicKey.encoded.clone(), chain.map { it.encoded.clone() })
    }
}
