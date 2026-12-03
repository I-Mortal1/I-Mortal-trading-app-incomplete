// I_Mortal unselected Android public codec. Never authentication/admission.
package imortal.productionadmissioncandidates

import android.util.JsonReader
import android.util.JsonToken
import java.io.StringReader
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

internal data class PublicWorkloadResult(
    val requestId: String, val state: String, val reason: String
)

internal object PublicWorkloadResultCodec {
    private fun invalid(): Nothing =
        throw IllegalArgumentException("I_Mortal_PUBLIC_WORKLOAD_RESULT_INVALID")

    fun parse(wire: ByteArray, expectedRequestId: String): PublicWorkloadResult {
        if (wire.size !in 1..512 || expectedRequestId.length != 32 ||
            expectedRequestId.any { it !in 'a'..'f' && it !in '0'..'9' }) invalid()
        try {
            val snapshot = wire.copyOf()
            val text = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(snapshot)).toString()
            // Match strict Python UTF8+JSON behavior: no silently skipped BOM.
            if (text.startsWith('\uFEFF')) invalid()
            val fields = mutableMapOf<String, String>()
            JsonReader(StringReader(text)).use { reader ->
                reader.isLenient = false
                if (reader.peek() != JsonToken.BEGIN_OBJECT) invalid()
                reader.beginObject()
                while (reader.hasNext()) {
                    val name = reader.nextName()
                    if (name !in setOf("protocol", "request_id", "state", "reason") ||
                        fields.containsKey(name) || reader.peek() != JsonToken.STRING) invalid()
                    fields[name] = reader.nextString()
                }
                reader.endObject()
                if (reader.peek() != JsonToken.END_DOCUMENT) invalid()
            }
            val allowed = mapOf(
                "unavailable" to setOf("not_admitted", "unsupported", "expired", "revoked"),
                "retired" to setOf("completed", "cancelled"),
                "retirement_uncertain" to setOf("cleanup_unconfirmed")
            )
            val state = fields["state"] ?: invalid()
            val reason = fields["reason"] ?: invalid()
            if (fields.size != 4 ||
                fields["protocol"] != "I_Mortal.public-workload-result.v1" ||
                fields["request_id"] != expectedRequestId ||
                allowed[state]?.contains(reason) != true) invalid()
            return PublicWorkloadResult(expectedRequestId, state, reason)
        } catch (_: Exception) {
            // No source input, decoder/provider detail, native handle or policy.
            invalid()
        }
    }
}
