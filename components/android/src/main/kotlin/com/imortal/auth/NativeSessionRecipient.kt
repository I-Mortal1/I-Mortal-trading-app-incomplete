package com.imortal.auth

import androidx.biometric.BiometricPrompt
import java.security.Signature
import javax.crypto.Cipher

/** Restricted native recipient proof. No browser bridge, account activation or
 * durable delivery store is supplied. Native caller must close on navigation. */
class NativeSessionRecipient private constructor(private val state: RecipientProofState) : AutoCloseable {
    private var pendingDelivery: DeliveryOperation?=null
    fun requestBytes(): ByteArray = state.requestBytes()
    @Synchronized fun prepareProof(key: RegistrationDeviceKey): Operation {
        // Original registration identities never authenticate or sign.
        close()
        error("AUTHENTICATION_KEY_ROLE_ENROLLMENT_REQUIRED")
    }
    /** Native caller authenticates the returned storage CryptoObject. The result
     * is encrypted pending material only: it does not acknowledge durable storage. */
    @Synchronized fun prepareDelivery(wire: ByteArray, storage: SessionProtection): DeliveryOperation {
        var protection: SessionProtection.Operation?=null
        try {
            require(wire.size in 1..2048)
            val copy=wire.clone()
            val requestDigest=NativeSessionEnvelope.digest(state.requestBytes())
            val envelopeDigest=NativeSessionEnvelope.digest(copy)
            state.consumeEnvelope(copy) { token ->
                val record=NativePendingRecordEnvelope.pack(requestDigest,envelopeDigest,token)
                try { protection=storage.prepareProtect(record) } finally { record.fill(0) }
            }
            return DeliveryOperation(state,protection ?: error("Storage unavailable"),
                requestDigest,envelopeDigest,storage.enrollmentId,state.accountRef,state.deviceRef).also { pendingDelivery=it }
        } catch (_: Exception) { protection?.close();state.close();error("Native delivery preparation denied") }
    }
    class PendingRecord internal constructor(private val ciphertext: ByteArray,
        val requestDigest: String,val envelopeDigest: String,internal val enrollmentId: java.util.UUID,
        internal val accountRef: String,internal val deviceRef: String) {
        fun encryptedBytes(): ByteArray=ciphertext.clone()
        override fun toString()="NativePendingSessionRecord [redacted]"
    }
    class DeliveryOperation internal constructor(private val state: RecipientProofState,
        private val protection: SessionProtection.Operation,private val requestDigest: String,
        private val envelopeDigest: String,private val enrollmentId: java.util.UUID,
        private val accountRef: String,private val deviceRef: String) : AutoCloseable {
        private var used=false
        @Synchronized fun cryptoObject(): BiometricPrompt.CryptoObject {
            try { check(!used);state.checkLive();return protection.cryptoObject() }
            catch (_: Exception) { close();error("Native pending encryption unavailable") }
        }
        @Synchronized fun complete(authenticatedCipher: Cipher): PendingRecord {
            check(!used);used=true
            var encrypted: ByteArray?=null
            try {
                state.checkLive();encrypted=protection.complete(authenticatedCipher);state.checkLive()
                return PendingRecord(encrypted.clone(),requestDigest,envelopeDigest,enrollmentId,accountRef,deviceRef)
            } catch (_: Exception) { error("Native pending encryption denied") }
            finally { encrypted?.fill(0);protection.close();state.close() }
        }
        @Synchronized override fun close() { used=true;protection.close();state.close() }
    }
    @Synchronized override fun close() { pendingDelivery?.close();pendingDelivery=null;state.close() }
    override fun toString() = "NativeSessionRecipient [redacted]"
    class Operation internal constructor(private val state: RecipientProofState,
        private val message: ByteArray, private val signature: Signature) : AutoCloseable {
        private var used=false
        private var proofCompleted=false
        @Synchronized fun cryptoObject(): BiometricPrompt.CryptoObject {
            TreasuryJitSigningGate.requireAccepted()
            TreasuryJitSigningGate.requireRoleSeparatedAuthentication()
            check(!used);state.checkLive();return BiometricPrompt.CryptoObject(signature)
        }
        /** Pass ONLY the Signature from the successful BIOMETRIC_STRONG system
         * prompt. A forged callback cannot satisfy Keystore's auth-per-use policy. */
        @Synchronized fun complete(authenticatedSignature: Signature): ByteArray {
            TreasuryJitSigningGate.requireAccepted()
            TreasuryJitSigningGate.requireRoleSeparatedAuthentication()
            check(!used);used=true
            try {
                state.checkLive();check(authenticatedSignature === signature)
                signature.update(message)
                TreasuryJitSigningGate.requireAccepted()
                TreasuryJitSigningGate.requireRoleSeparatedAuthentication()
                state.checkLive()
                val der=signature.sign()
                try {
                    TreasuryJitSigningGate.requireAccepted()
                    TreasuryJitSigningGate.requireRoleSeparatedAuthentication()
                    state.checkLive()
                    val proof=state.finish(der);proofCompleted=true;message.fill(0);return proof
                } finally { der.fill(0) }
            } catch (_: Exception) { state.close(); error("Native recipient proof denied") }
            finally { message.fill(0) }
        }
        // Releasing a completed prompt operation must preserve the recipient
        // needed for its later encrypted delivery. Parent close still cancels it.
        @Synchronized override fun close() { used=true;if(!proofCompleted)state.close();message.fill(0) }
    }
    companion object {
        fun create(subject: Map<String,String>, sessionCommitDigest: String,
                   deviceFingerprint: String, expiresAt: Long,
                   currentAttestedChannel: () -> Boolean): NativeSessionRecipient =
            NativeSessionRecipient(RecipientProofState.create(subject.toMap(),sessionCommitDigest,
                deviceFingerprint,expiresAt,currentAttestedChannel))
    }
}
