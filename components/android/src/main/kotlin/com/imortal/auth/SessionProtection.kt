package com.imortal.auth

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import java.nio.channels.FileChannel
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** Separate StrongBox session-storage key. No wallet/registration key reuse.
 * Host supplies fresh BiometricPrompt authentication for each prepared operation.
 * Ciphertext only may be persisted. This is not a durable activation store. */
class SessionProtection(context: Context, registrationId: UUID) {
    init { require(registrationId != UUID(0L, 0L)) { "Registration identity required" } }
    internal val enrollmentId = registrationId
    private val context = context.applicationContext
    private val alias = "imortal.session.storage.$registrationId"
    private val aad = ("I-MORTAL:SESSION-STORAGE:V1\n$registrationId").toByteArray(Charsets.US_ASCII)
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    fun createForAuthorizedEnrollment() {
        DeviceOperationAdmission.requireEnrollment()
        requireAvailable()
        check(!store.containsAlias(alias)) { "Existing storage key must not be replaced" }
        // Atomic, non-secret reservation across processes; failed creation remains
        // reserved for explicit recovery. Never delete-and-retry an uncertain alias.
        val marker = context.noBackupFilesDir.toPath().resolve("$alias.reserved")
        FileChannel.open(marker, setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            .use { it.force(true) }
        check(!store.containsAlias(alias)) { "Existing storage key must not be replaced" }
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).setIsStrongBoxBacked(true)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true).build())
        }.generateKey()
        checkedKey()
    }
    fun prepareProtect(plaintext: ByteArray): Operation {
        DeviceOperationAdmission.requireRecordAccess()
        require(plaintext.size in 1..16384)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, checkedKey()); updateAAD(aad)
        }
        return Operation(cipher, plaintext.clone(), true)
    }
    fun prepareUnprotect(envelope: ByteArray): Operation {
        DeviceOperationAdmission.requireRecordAccess()
        val (iv, ciphertext) = SessionRecordEnvelope.unpack(envelope)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, checkedKey(), GCMParameterSpec(128, iv))
            updateAAD(aad)
        }
        return Operation(cipher, ciphertext, false)
    }
    private fun requireAvailable() {
        check(Build.VERSION.SDK_INT >= 31) { "API 31 required for StrongBox metadata verification" }
        check(context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) { "StrongBox required" }
        check(BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            == BiometricManager.BIOMETRIC_SUCCESS) { "Strong biometrics required" }
    }
    private fun checkedKey(): SecretKey {
        requireAvailable()
        val key = store.getKey(alias, null) as? SecretKey ?: error("Enrolled storage key unavailable")
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
        check(Build.VERSION.SDK_INT >= 31) { "API 31 required for StrongBox metadata verification" }
        check(info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX) { "StrongBox key required" }
        check(info.keySize == 256 && info.origin == KeyProperties.ORIGIN_GENERATED &&
            info.purposes == (KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT) &&
            info.blockModes.toSet() == setOf(KeyProperties.BLOCK_MODE_GCM) &&
            info.encryptionPaddings.toSet() == setOf(KeyProperties.ENCRYPTION_PADDING_NONE) &&
            info.isUserAuthenticationRequired && info.userAuthenticationValidityDurationSeconds <= 0 &&
            info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG &&
            info.isInvalidatedByBiometricEnrollment) { "Storage key policy mismatch" }
        return key
    }
    class Operation internal constructor(private val cipher: Cipher, private val input: ByteArray,
                                         private val encrypt: Boolean) : AutoCloseable {
        private val consumed = AtomicBoolean(false)
        private val createdAt = SystemClock.elapsedRealtime()
        fun cryptoObject(): BiometricPrompt.CryptoObject {
            DeviceOperationAdmission.requireRecordAccess()
            check(!consumed.get()); return BiometricPrompt.CryptoObject(cipher)
        }
        /** Supply result.cryptoObject.cipher from the successful system prompt only.
         * Keystore independently enforces authentication; callback alone cannot unlock. */
        fun complete(authenticatedCipher: Cipher): ByteArray {
            check(consumed.compareAndSet(false, true)) { "Operation consumed" }
            try {
                DeviceOperationAdmission.requireRecordAccess()
                check(authenticatedCipher === cipher && SystemClock.elapsedRealtime() - createdAt in 0..60000)
                val result = cipher.doFinal(input)
                if (!encrypt) return result
                return SessionRecordEnvelope.pack(cipher.iv, result)
            } finally { input.fill(0) }
        }
        override fun close() { if (consumed.compareAndSet(false, true)) input.fill(0) }
        override fun toString() = "SessionProtection.Operation [redacted]"
    }
}
