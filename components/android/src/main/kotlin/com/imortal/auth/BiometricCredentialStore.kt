package com.imortal.auth

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Cryptographic biometric login, including strong fingerprint authentication.
 * Android may also accept a Class 3 face sensor. No device PIN fallback.
 * Persist encrypted data only; the host exchanges unlocked bytes with its server.
 * Use one instance per account and serialize save/unlock/remove operations.
 */
class BiometricCredentialStore(context: Context, accountId: String) {
    private val context = context.applicationContext
    private val alias = "imortal.refresh." + MessageDigest.getInstance("SHA-256")
        .digest(accountId.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    private val preferences by lazy { this.context.getSharedPreferences(alias, Context.MODE_PRIVATE) }
    private val keystore by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    init { require(accountId.isNotBlank()) }

    fun available(): Boolean = BiometricManager.from(context).canAuthenticate(
        BiometricManager.Authenticators.BIOMETRIC_STRONG
    ) == BiometricManager.BIOMETRIC_SUCCESS

    /** After verified password login/opt-in or refresh rotation, encrypt with a
     * fresh authenticated operation. Invoke on the host activity's main thread.
     */
    fun save(activity: FragmentActivity, credential: ByteArray, result: (Result<Unit>) -> Unit) {
        DeviceOperationAdmission.requireRecordAccess()
        if (credential.isEmpty() || !available()) {
            result(Result.failure(IllegalStateException("Strong biometrics unavailable or empty credential")))
            return
        }
        val cipher = try {
            val key = (keystore.getKey(alias, null) as? SecretKey) ?: createKey()
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        } catch (error: Exception) { result(Result.failure(error)); return }
        prompt(activity, cipher, { authenticated ->
            val outcome = runCatching {
                val encrypted = authenticated.doFinal(credential)
                check(preferences.edit()
                    .putString("iv", encode(authenticated.iv))
                    .putString("ciphertext", encode(encrypted)).commit())
            }
            result(outcome)
        }, { result(Result.failure(it)) })
    }

    fun unlock(activity: FragmentActivity, result: (Result<ByteArray>) -> Unit) {
        DeviceOperationAdmission.requireRecordAccess()
        if (!available()) {
            result(Result.failure(IllegalStateException("Strong biometrics unavailable"))); return
        }
        val cipher = try {
            val key = keystore.getKey(alias, null) as? SecretKey ?: error("Password login required")
            val iv = decode(preferences.getString("iv", null) ?: error("No credential"))
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        } catch (error: Exception) { result(Result.failure(error)); return }
        val encrypted = try {
            decode(preferences.getString("ciphertext", null) ?: error("No credential"))
        } catch (error: Exception) { result(Result.failure(error)); return }
        prompt(activity, cipher, { authenticated ->
            val outcome = runCatching { authenticated.doFinal(encrypted) }
            result(outcome)
        }, { result(Result.failure(it)) })
    }

    fun remove() {
        check(preferences.edit().clear().commit())
        if (keystore.containsAlias(alias)) keystore.deleteEntry(alias)
    }

    private fun createKey(): SecretKey = KeyGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"
    ).apply {
        init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build())
    }.generateKey()

    private fun prompt(activity: FragmentActivity, cipher: Cipher,
                       success: (Cipher) -> Unit, failure: (Exception) -> Unit) {
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticated = result.cryptoObject?.cipher
                    if (authenticated == null) failure(IllegalStateException("Missing biometric crypto operation"))
                    else success(authenticated)
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    failure(IllegalStateException("Biometric authentication denied ($errorCode)"))
                }
                // Failed scans keep the system prompt open; they never release a credential.
            })
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder()
            .setTitle("Sign in to I-Mortal")
            .setSubtitle("Verify with your device biometrics")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .build(), BiometricPrompt.CryptoObject(cipher))
    }

    private fun encode(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
    private fun decode(value: String) = Base64.decode(value, Base64.NO_WRAP)
}
