using System.Security.Cryptography;
using System.Text.Json;

namespace IMortal.NativeSessionStorage;

/// <summary>Internal signed-evidence precondition for future renewal promotion.
/// Does not store, replace, activate or authorize a session. Live nonce/channel,
/// exact store-generation CAS and current server authorization remain mandatory.</summary>
internal static class NativeSessionReplacementEvidence
{
    internal static void Verify(NativeStorageProfile profile, NativeStoredRecord current,
        NativeStoredRecord replacement, long now)
    {
        try
        {
            static NativeStoredRecord Snapshot(NativeStoredRecord value)
            {
                if (value.Payload.Length is < 1 or > 4096 || value.Signature.Length != 64) throw new CryptographicException();
                return new NativeStoredRecord { Stage = value.Stage, Created = value.Created,
                    Request = value.Request, Envelope = value.Envelope, Activation = value.Activation,
                    Payload = value.Payload.ToArray(), Signature = value.Signature.ToArray() };
            }
            using var before = Snapshot(current); using var after = Snapshot(replacement);
            current = before; replacement = after;
            profile.Check();
            if (current.Stage != NativeCredentialStage.Active || replacement.Stage != NativeCredentialStage.Active)
                throw new CryptographicException();
            profile.Verify(current, now, atPromotion: false);
            profile.Verify(replacement, now, atPromotion: true);
            using var oldDoc = JsonDocument.Parse(current.Payload);
            using var newDoc = JsonDocument.Parse(replacement.Payload);
            var old = oldDoc.RootElement; var next = newDoc.RootElement;
            foreach (var name in new[] { "account_ref", "device_ref", "session_ref", "grant_ref" })
                if (old.GetProperty("subject").GetProperty(name).GetString() != next.GetProperty("subject").GetProperty(name).GetString())
                    throw new CryptographicException();
            var revision = old.GetProperty("session_revision").GetInt64();
            if (revision == long.MaxValue || next.GetProperty("session_revision").GetInt64() != revision + 1 ||
                next.GetProperty("issued_at").GetInt64() < old.GetProperty("issued_at").GetInt64())
                throw new CryptographicException();
            foreach (var name in new[] { "request_digest", "envelope_digest", "delivery_commit_digest", "session_commit_digest", "native_nonce" })
                if (old.GetProperty(name).GetString() == next.GetProperty(name).GetString()) throw new CryptographicException();
            if (current.Activation == replacement.Activation) throw new CryptographicException();
            profile.Check();
        }
        catch { throw new CryptographicException("Native replacement evidence denied."); }
    }
}
