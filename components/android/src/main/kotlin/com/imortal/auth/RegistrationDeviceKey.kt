package com.imortal.auth

import android.content.Context
import java.security.KeyStore
import java.security.Signature
import java.util.UUID

/** Retired signing-identity compatibility adapter, not an encryption-root issuer.
 * Its public creator and signing APIs permanently deny. Replacement enrollment
 * must authenticate the server's
 * registration challenge and authorization before invoking key creation.
 * StrongBox is mandatory: the frozen policy has no approved TEE fallback.
 * Server completion requires independent attestation and a separately enrolled
 * authentication key; the original registration key never signs.
 */
class RegistrationDeviceKey(registrationId: UUID, context: Context? = null) {
    init { require(registrationId != UUID(0L, 0L)) { "Registration identity required" } }
    private val enrollmentContext = context?.applicationContext
    private val alias = "imortal.registration.identity.$registrationId"
    // Constructing a descriptor must not open native key state before admission.
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    data class PublicIdentity(val keyAlias: String, val publicKeySpki: ByteArray,
                              val attestationChain: List<ByteArray>,
                              val algorithm: String = "ECDSA-P256-SHA256-P1363")

    /** Compatibility entrypoint: legacy signing-identity creation is retired. */
    fun createForAuthorizedRegistration(attestationChallenge: ByteArray): PublicIdentity {
        // No enrollment or JIT acceptance can reactivate this legacy signing role.
        throw IllegalStateException("LEGACY_REGISTRATION_SIGNING_IDENTITY_RETIRED")
    }

    /** Permanent original-key prohibition; separate authentication keys
     * must replace these compatibility APIs. Execution JIT cannot enable them. */
    fun preparePossessionProof(): Signature =
        error("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN")

    // Public metadata only; not possession, attestation or authorization.
    internal fun recipientPublicIdentity(): ByteArray =
        store.getCertificate(alias)?.publicKey?.encoded?.clone()
            ?: error("Enrolled registration public identity unavailable")

    internal fun prepareRecipientProof(): Signature =
        error("ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN")

    /** Compatibility formatter for public signature bytes only. This operation
     * cannot create a signature or authorize use of the registration key. */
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
