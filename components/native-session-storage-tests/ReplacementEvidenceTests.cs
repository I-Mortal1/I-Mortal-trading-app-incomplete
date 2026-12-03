using IMortal.NativeSessionStorage;
using IMortal.NativeDeviceSession;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

internal static class ReplacementEvidenceTests
{
    internal static int Run(byte[] fixture)
    {
        // Software signing fixture only: no enrollment, token or account grant.
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = signer.ExportSubjectPublicKeyInfo(); var checks = 0; var allowed = true;
        var old = JsonNode.Parse(fixture)!.AsObject();
        old["signer_fingerprint"] = Convert.ToHexStringLower(SHA256.HashData(key));
        var subject = old["subject"]!.AsObject();
        var profile = new NativeStorageProfile(key, "https://wallet.example",
            subject["account_ref"]!.GetValue<string>(), subject["device_ref"]!.GetValue<string>(), () => allowed);
        JsonObject Next(JsonObject value)
        {
            var result = value.DeepClone().AsObject();
            foreach (var name in new[] { "request_digest", "envelope_digest", "delivery_commit_digest", "session_commit_digest", "native_nonce" })
                result[name] = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes("replacement:" + name)));
            result["session_revision"] = 2; result["issued_at"] = 1700000005; result["expires_at"] = 1700000035;
            return result;
        }
        NativeStoredRecord Sign(JsonObject value)
        {
            var payload = Encoding.UTF8.GetBytes(value.ToJsonString());
            var message = Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(payload).ToArray();
            var signature = signer.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return new NativeStoredRecord { Stage = NativeCredentialStage.Active, Created = 1699999990,
                Request = value["request_digest"]!.GetValue<string>(), Envelope = value["envelope_digest"]!.GetValue<string>(),
                Payload = payload, Signature = signature,
                Activation = Convert.ToHexStringLower(SHA256.HashData(message.Concat(signature).ToArray())) };
        }
        void Verify(JsonObject previous, JsonObject next, long now = 1700000010)
        {
            using var a = Sign(previous); using var b = Sign(next);
            NativeSessionReplacementEvidence.Verify(profile, a, b, now);
        }
        void Deny(Action call)
        {
            try { call(); } catch (CryptographicException e) {
                if (e.Message != "Native replacement evidence denied.") throw new Exception("Unredacted replacement failure.");
                checks++; return;
            }
            throw new Exception("Unsafe replacement evidence accepted.");
        }
        var next = Next(old); Verify(old, next); checks++;
        Deny(() => Verify(old, old));
        foreach (var name in new[] { "request_digest", "envelope_digest", "delivery_commit_digest", "session_commit_digest", "native_nonce" })
        {
            var bad = next.DeepClone().AsObject(); bad[name] = old[name]!.DeepClone(); Deny(() => Verify(old, bad));
        }
        foreach (var name in new[] { "account_ref", "device_ref", "session_ref", "grant_ref" })
        {
            var bad = next.DeepClone().AsObject(); bad["subject"]![name] = new string('9', 64); Deny(() => Verify(old, bad));
        }
        foreach (var revision in new long[] { 0, 1, 3, long.MaxValue })
        {
            var bad = next.DeepClone().AsObject(); bad["session_revision"] = revision; Deny(() => Verify(old, bad));
        }
        var maximum = old.DeepClone().AsObject(); maximum["session_revision"] = long.MaxValue;
        Deny(() => Verify(maximum, next));
        var earlier = next.DeepClone().AsObject(); earlier["issued_at"] = 1699999999; earlier["expires_at"] = 1700000029;
        Deny(() => Verify(old, earlier));
        Deny(() => Verify(old, next, 1700000004)); Deny(() => Verify(old, next, 1700000035));
        var historical = next.DeepClone().AsObject(); historical["issued_at"] = 1700000031; historical["expires_at"] = 1700000061;
        Verify(old, historical, 1700000040); checks++; // Prior receipt deadline is not account expiry.
        allowed = false; Deny(() => Verify(old, next)); allowed = true;
        using (var a = Sign(old)) using (var b = Sign(next))
        {
            b.Signature[0] ^= 1; Deny(() => NativeSessionReplacementEvidence.Verify(profile, a, b, 1700000010));
        }
        return checks;
    }
}
