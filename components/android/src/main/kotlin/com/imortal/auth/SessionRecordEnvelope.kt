package com.imortal.auth

/** Bounded wire format only. Does not authenticate ciphertext or supply keys. */
internal object SessionRecordEnvelope {
    private val magic = byteArrayOf(73, 77, 65, 83, 48, 48, 49, 0)
    fun pack(iv: ByteArray, ciphertextWithTag: ByteArray): ByteArray {
        require(iv.size == 12 && ciphertextWithTag.size in 17..16400)
        return magic + iv + ciphertextWithTag
    }
    fun unpack(envelope: ByteArray): Pair<ByteArray, ByteArray> {
        // Reject oversized input before allocating a private snapshot.
        require(envelope.size in 37..16420)
        val copy = envelope.clone()
        require(copy.size in 37..16420 && copy.copyOfRange(0, 8).contentEquals(magic))
        return copy.copyOfRange(8, 20) to copy.copyOfRange(20, copy.size)
    }
}
