package com.imortal.auth

/** Internal signed-evidence precondition only. No storage mutation, activation,
 * token exposure or account grant. Live nonce/channel, exact generation CAS and
 * current server authorization must still gate any future replacement. */
internal object NativeSessionReplacementEvidence {
    internal data class Receipt(val request: String,val envelope: String,
        val payload: ByteArray,val signature: ByteArray,val digest: String) {
        override fun toString()="NativeReplacementReceipt [redacted]"
    }
    fun verify(profile: NativeSessionStoreProfile,current: Receipt,replacement: Receipt,now: Long) {
        try {
            fun snapshot(value: Receipt): Receipt {
                require(value.payload.size in 1..4096 && value.signature.size==64)
                return value.copy(payload=value.payload.clone(),signature=value.signature.clone())
            }
            val before=snapshot(current);val after=snapshot(replacement)
            profile.check()
            for(receipt in listOf(before,after)) NativeSessionActivation.verifyStored(profile,
                receipt.request,receipt.envelope,receipt.payload,receipt.signature,receipt.digest,now)
            // verifyStored has already checked exact canonical signed structure.
            val old=before.payload.toString(Charsets.US_ASCII)
            val next=after.payload.toString(Charsets.US_ASCII)
            fun field(text: String,name: String)=Regex("\"$name\":\"([0-9a-f]{64})\"").find(text)!!.groupValues[1]
            fun number(text: String,name: String)=Regex("\"$name\":([0-9]{1,19})(?=[,}])").find(text)!!.groupValues[1].toLong()
            for(name in listOf("account_ref","device_ref","session_ref","grant_ref")) require(field(old,name)==field(next,name))
            val revision=number(old,"session_revision")
            require(revision<Long.MAX_VALUE && number(next,"session_revision")==revision+1)
            require(number(next,"issued_at")>=number(old,"issued_at") && now<number(next,"expires_at"))
            for(name in listOf("request_digest","envelope_digest","delivery_commit_digest","session_commit_digest","native_nonce"))
                require(field(old,name)!=field(next,name))
            require(before.digest!=after.digest)
            profile.check()
        } catch (_: Exception) { error("Native replacement evidence denied") }
    }
}
