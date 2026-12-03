// I_Mortal unselected public data codec. Not native authentication/admission.
// No project inclusion or production route is enabled by this source.
using System;
using System.Text;
using System.Text.Json;

namespace I_Mortal.ProductionAdmissionCandidates;

// Forgeable public data by design: never treat this value as an authority object.
internal readonly record struct PublicWorkloadResult(
    string RequestId, string State, string Reason);

internal static class PublicWorkloadResultCodec
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    // The expected ID must originate in the trusted outstanding-request registry.
    // Channel/account/epoch authentication, freshness and effect authorization
    // remain required separately. A true result means public syntax acceptance.
    internal static bool TryParse(
        ReadOnlySpan<byte> wire, string? expectedRequestId,
        out PublicWorkloadResult result)
    {
        result = default;
        if (wire.Length is < 1 or > 512 || !ValidRequestId(expectedRequestId))
            return false;
        // Bound the copy and stop later caller mutation affecting this parser.
        // This is not an atomic snapshot of malicious concurrently written memory.
        byte[] snapshot = wire.ToArray();
        try
        {
            StrictUtf8.GetCharCount(snapshot);
            var reader = new Utf8JsonReader(snapshot, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 2
            });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                return false;

            int seen = 0;
            string? protocol = null, request = null, state = null, reason = null;
            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                    return false;
                string? name = reader.GetString();
                int bit = name switch
                {
                    "protocol" => 1, "request_id" => 2,
                    "state" => 4, "reason" => 8, _ => 0
                };
                // GetString decodes escaped names before duplicate comparison.
                if (bit == 0 || (seen & bit) != 0 || !reader.Read()
                    || reader.TokenType != JsonTokenType.String)
                    return false;
                seen |= bit;
                string? value = reader.GetString();
                switch (bit)
                {
                    case 1: protocol = value; break;
                    case 2: request = value; break;
                    case 4: state = value; break;
                    case 8: reason = value; break;
                }
            }
            if (reader.TokenType != JsonTokenType.EndObject || seen != 15
                || reader.Read()
                || protocol != "I_Mortal.public-workload-result.v1"
                || !string.Equals(request, expectedRequestId, StringComparison.Ordinal)
                || !ValidStateReason(state, reason))
                return false;
            result = new PublicWorkloadResult(request!, state!, reason!);
            return true;
        }
        catch (JsonException) { return false; }
        catch (DecoderFallbackException) { return false; }
        catch (InvalidOperationException) { return false; }
        catch (ArgumentException) { return false; }
    }

    private static bool ValidRequestId(string? value)
    {
        if (value is null || value.Length != 32) return false;
        foreach (char c in value)
            if (!(c is >= 'a' and <= 'f' or >= '0' and <= '9')) return false;
        return true;
    }

    private static bool ValidStateReason(string? state, string? reason) =>
        state switch
        {
            "unavailable" => reason is "not_admitted" or "unsupported" or "expired" or "revoked",
            "retired" => reason is "completed" or "cancelled",
            "retirement_uncertain" => reason == "cleanup_unconfirmed",
            _ => false
        };
}
