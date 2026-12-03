package com.imortal.auth

/** Internal authenticated storage plaintext. Binds the token to its exact
 * delivery before encryption; it is never a public token or credential API. */
internal object NativePendingRecordEnvelope {
    private val domain="I-MORTAL:NATIVE-PENDING:V1\n".toByteArray(Charsets.US_ASCII)
    fun pack(request: String,envelope: String,token: ByteArray): ByteArray {
        require(valid(request) && valid(envelope) && token.size==32)
        return domain+(request+"\n"+envelope+"\n").toByteArray(Charsets.US_ASCII)+token
    }
    fun acknowledge(record: ByteArray,request: String,envelope: String): String {
        require(valid(request) && valid(envelope))
        val prefix=domain+(request+"\n"+envelope+"\n").toByteArray(Charsets.US_ASCII)
        require(record.size==prefix.size+32 && java.security.MessageDigest.isEqual(prefix,record.copyOfRange(0,prefix.size)))
        val token=record.copyOfRange(prefix.size,record.size)
        try {
            val mac=javax.crypto.Mac.getInstance("HmacSHA256").run {
                init(javax.crypto.spec.SecretKeySpec(token,"HmacSHA256"))
                doFinal(("I-MORTAL:NATIVE-SESSION-STORED:V1\n"+envelope).toByteArray(Charsets.US_ASCII))
            }
            try { return java.util.Base64.getEncoder().encodeToString(mac) } finally { mac.fill(0) }
        } finally { token.fill(0) }
    }
    private fun valid(value: String)=value.matches(Regex("^[0-9a-f]{64}$"))
}
