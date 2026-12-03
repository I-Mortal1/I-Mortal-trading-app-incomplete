package com.imortal.auth

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/** Call only from a trusted native transaction review. A new CryptoObject is
 * created for each single-use challenge. No PIN/password fallback or cached auth.
 * The proof authenticates consent; manual transactions require the separately
 * enrolled device plus independent HSM threshold route, with JIT/ZK authorization.
 * This approval helper is not a threshold implementation or signer enrollment.
 */
class ChatTransactionBiometric(private val activity: FragmentActivity,
                               private val deviceKey: TransactionApprovalKey) {
    fun approve(challenge: ByteArray, summary: String,
                success: (ByteArray) -> Unit, failure: () -> Unit) {
        try { TreasuryJitSigningGate.requireDeviceApprovalSigningProfile() } catch (_: Exception) { failure(); return }
        require(challenge.isNotEmpty() && challenge.size <= 16384)
        require(summary.isNotBlank() && summary.length <= 4000)
        val exactChallenge = challenge.clone()
        if (BiometricManager.from(activity).canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            failure(); return
        }
        val operation = try { deviceKey.preparePossessionProof() } catch (_: Exception) { failure(); return }
        var completed = false
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    if (!completed) { completed = true; exactChallenge.fill(0); failure() }
                }
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (completed) return
                    completed = true
                    try {
                        // Biometric interaction may outlive the original admission.
                        TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
                        check(result.cryptoObject?.signature === operation)
                        operation.update(exactChallenge)
                        TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
                        val der = operation.sign()
                        try {
                            TreasuryJitSigningGate.requireDeviceApprovalSigningProfile()
                            success(deviceKey.normalizeProof(der))
                        } finally { der.fill(0) }
                    } catch (_: Exception) { failure() }
                    finally { exactChallenge.fill(0) }
                }
            })
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder()
            .setTitle("Approve I_Mortal transaction")
            .setSubtitle(summary.take(240))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel").build(), BiometricPrompt.CryptoObject(operation))
    }
}
