using System.Security.Cryptography;
using System.Text.Json;

namespace IMortal.TrustBroker.Security.ConfidentialCompute;

/// <summary>Opaque public scope resolved ONLY from the independent committed registry.</summary>
public sealed record CommittedUserOperation(string RequestId, string RequestDigest, string Nonce,
    string PolicyDigest, string WorkloadDigest, long PolicyRevision, long GrantRevision,
    long IssuedAt, long ExpiresAt);

public interface ICommittedUserOperationRegistry
{
    // Authenticate issuance ownership, exact subject/operation/workload/policy,
    // authoritative commit, current grant/enrollment, revisions and consumed state.
    bool TryResolve(IssuedAuthorization issued, out CommittedUserOperation? operation);
    bool IsCurrent(IssuedAuthorization issued, CommittedUserOperation operation, long now);
}

public interface IProtectedRootReceiptSigner
{
    // Protected enrolled receipt-key operation (explicit Ed25519-v1 or P-256-v2 profile). No key export or generic
    // caller-selected signing capability. Independently validate commit and scope.
    byte[] SignRootReceipt(AuthorizationCommit committed, ReadOnlyMemory<byte> canonicalReceipt);
}

public interface IPublicOperationReceiptStore
{
    // Durable insert-once under the independently authenticated request ID/hash.
    // Unknown outcomes deny. No upsert/reset or newly signed retry is permitted.
    bool TryPublishOnce(string requestId, string requestDigest, ReadOnlyMemory<byte> canonicalReceipt,
        string base64UrlSignature);
}

/// <summary>
/// Exact-operation protected receipt production invoked by the root commit hook.
/// Missing registry, protected signer, durable store or trusted clock has no
/// approving fallback. This does not implement those production dependencies.
/// </summary>
public sealed class ScopedOperationReceiptPublisher : ICommittedOperationReceiptPublisher
{
    private const string Protocol = "imortal-root-operation-commit-v1";
    private readonly ICommittedUserOperationRegistry _registry;
    private readonly IProtectedRootReceiptSigner _signer;
    private readonly IPublicOperationReceiptStore _store;
    private readonly ISecurityClock _clock;

    public ScopedOperationReceiptPublisher(ICommittedUserOperationRegistry registry,
        IProtectedRootReceiptSigner signer, IPublicOperationReceiptStore store, ISecurityClock clock)
    {
        _registry=registry ?? throw new ArgumentNullException(nameof(registry));
        _signer=signer ?? throw new ArgumentNullException(nameof(signer));
        _store=store ?? throw new ArgumentNullException(nameof(store));
        _clock=clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public static string IntentOperation(CommittedUserOperation operation)
    {
        // Identical to Python canonical ASCII JSON for this strictly ASCII schema.
        var descriptor = new SortedDictionary<string,object>(StringComparer.Ordinal) {
            ["nonce"]=operation.Nonce,["request_digest"]=operation.RequestDigest,["request_id"]=operation.RequestId
        };
        return Protocol+":"+Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(descriptor)));
    }

    public bool TryPublish(AuthorizationCommit committed)
    {
        try
        {
            if (committed?.Issued is not { } issued || committed.Developer is not null ||
                issued.Owner.Intent.Domain!=UmbrellaSecurityDomain.UserRuntime ||
                !_registry.TryResolve(issued,out var o) || o is null) return false;
            if (!Hex(o.RequestId) || !Hex(o.RequestDigest) || !Hex(o.Nonce) || !Hex(o.PolicyDigest) ||
                !Hex(o.WorkloadDigest) || o.PolicyRevision<1 || o.GrantRevision<1 ||
                issued.Owner.Intent.Operation!=IntentOperation(o) || issued.Owner.Intent.Workload!=o.WorkloadDigest)
                return false;
            var now=_clock.UtcNow.ToUnixTimeSeconds();
            if (o.IssuedAt<0 || !(o.IssuedAt<=now && now<o.ExpiresAt) ||
                o.ExpiresAt-o.IssuedAt>120 || !_registry.IsCurrent(issued,o,now)) return false;
            var receipt=new SortedDictionary<string,object>(StringComparer.Ordinal) {
                ["protocol"]=Protocol,["request_id"]=o.RequestId,["request_digest"]=o.RequestDigest,
                ["nonce"]=o.Nonce,["policy_digest"]=o.PolicyDigest,["workload_digest"]=o.WorkloadDigest,
                ["policy_revision"]=o.PolicyRevision,["grant_revision"]=o.GrantRevision,
                ["committed_at"]=now,["expires_at"]=o.ExpiresAt
            };
            var bytes=JsonSerializer.SerializeToUtf8Bytes(receipt);
            var signature=_signer.SignRootReceipt(committed,bytes);
            var after=_clock.UtcNow.ToUnixTimeSeconds();
            if (signature is null || signature.Length!=64 || after<now || after>=o.ExpiresAt ||
                !_registry.IsCurrent(issued,o,after)) return false;
            var encoded=Convert.ToBase64String(signature).TrimEnd('=').Replace('+','-').Replace('/','_');
            return _store.TryPublishOnce(o.RequestId,o.RequestDigest,bytes,encoded);
        }
        catch { return false; }
    }

    private static bool Hex(string? value) => value is { Length:64 } && value.All(c=> c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
