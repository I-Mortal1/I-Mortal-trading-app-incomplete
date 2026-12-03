using System.Security.Cryptography;
using System.Text.Json;
namespace IMortal.TrustBroker.Security.ConfidentialCompute;

/// <summary>Public custody scope from the independently authenticated committed registry.</summary>
public sealed record CommittedCustodyOperation(string RequestId,string RequestDigest,string Nonce,
    string PolicyDigest,string SignerFingerprint,string WorkloadDigest,long GrantRevision,long IssuedAt,long ExpiresAt);
public interface ICommittedCustodyOperationRegistry
{
    // Resolve and revalidate the original root commit, account/device/session/grant,
    // exact permit, network/code/simulation/nonce/budget and enrolled HSM key role.
    bool TryResolve(IssuedAuthorization issued,out CommittedCustodyOperation? operation);
    bool IsCurrent(IssuedAuthorization issued,CommittedCustodyOperation operation,long now);
}

/// <summary>Matches the custody service's distinct signed receipt protocol.</summary>
public sealed class ScopedCustodyReceiptPublisher : ICommittedOperationReceiptPublisher
{
    private const string Protocol="imortal-root-custody-commit-v1";
    private readonly ICommittedCustodyOperationRegistry _registry;
    private readonly IProtectedRootReceiptSigner _signer;
    private readonly IPublicOperationReceiptStore _store;
    private readonly ISecurityClock _clock;
    public ScopedCustodyReceiptPublisher(ICommittedCustodyOperationRegistry registry,IProtectedRootReceiptSigner signer,
        IPublicOperationReceiptStore store,ISecurityClock clock)
    {
        _registry=registry??throw new ArgumentNullException(nameof(registry));
        _signer=signer??throw new ArgumentNullException(nameof(signer));
        _store=store??throw new ArgumentNullException(nameof(store));
        _clock=clock??throw new ArgumentNullException(nameof(clock));
    }
    public static string IntentOperation(CommittedCustodyOperation o)
    {
        var descriptor=new SortedDictionary<string,object>(StringComparer.Ordinal) {
            ["request_id"]=o.RequestId,["request_digest"]=o.RequestDigest,["nonce"]=o.Nonce,
            ["policy_digest"]=o.PolicyDigest,["signer_fingerprint"]=o.SignerFingerprint
        };
        return Protocol+":"+Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(descriptor)));
    }
    public bool TryPublish(AuthorizationCommit committed)
    {
        try
        {
            if(committed?.Issued is not {} issued||committed.Developer is not null||
                issued.Owner.Intent.Domain!=UmbrellaSecurityDomain.UserRuntime||!_registry.TryResolve(issued,out var o)||o is null)return false;
            if(!Hex(o.RequestId)||!Hex(o.RequestDigest)||!Hex(o.Nonce)||!Hex(o.PolicyDigest)||!Hex(o.SignerFingerprint)||!Hex(o.WorkloadDigest)||
                o.GrantRevision<1||issued.Owner.Intent.Operation!=IntentOperation(o)||issued.Owner.Intent.Workload!=o.WorkloadDigest)return false;
            var now=_clock.UtcNow.ToUnixTimeSeconds();
            if(o.IssuedAt<0||!(o.IssuedAt<=now&&now<o.ExpiresAt)||o.ExpiresAt-o.IssuedAt>120||!_registry.IsCurrent(issued,o,now))return false;
            var receipt=new SortedDictionary<string,object>(StringComparer.Ordinal) {
                ["protocol"]=Protocol,["request_id"]=o.RequestId,["request_digest"]=o.RequestDigest,["nonce"]=o.Nonce,
                ["policy_digest"]=o.PolicyDigest,["signer_fingerprint"]=o.SignerFingerprint,
                ["committed_at"]=now,["expires_at"]=o.ExpiresAt,["grant_revision"]=o.GrantRevision
            };
            var bytes=JsonSerializer.SerializeToUtf8Bytes(receipt);var signature=_signer.SignRootReceipt(committed,bytes);
            var after=_clock.UtcNow.ToUnixTimeSeconds();
            if(signature is null||signature.Length!=64||after<now||after>=o.ExpiresAt||!_registry.IsCurrent(issued,o,after))return false;
            var encoded=Convert.ToBase64String(signature).TrimEnd('=').Replace('+','-').Replace('/','_');
            return _store.TryPublishOnce(o.RequestId,o.RequestDigest,bytes,encoded);
        }
        catch{return false;}
    }
    private static bool Hex(string? value)=>value is {Length:64}&&value.All(c=>c is >= '0' and <= '9' or >= 'a' and <= 'f');
}

/// <summary>UserRuntime composition only; never routes developer source authority into a user receipt.</summary>
public sealed class UserRuntimeReceiptRouter : ICommittedOperationReceiptPublisher
{
    private readonly ScopedOperationReceiptPublisher _operations;
    private readonly ScopedCustodyReceiptPublisher _custody;
    public UserRuntimeReceiptRouter(ScopedOperationReceiptPublisher operations,ScopedCustodyReceiptPublisher custody)
    { _operations=operations??throw new ArgumentNullException(nameof(operations));_custody=custody??throw new ArgumentNullException(nameof(custody)); }
    public bool TryPublish(AuthorizationCommit committed)
    {
        if(committed?.Issued?.Owner.Intent is not {} intent||intent.Domain!=UmbrellaSecurityDomain.UserRuntime)return false;
        if(intent.Operation.StartsWith("imortal-root-operation-commit-v1:",StringComparison.Ordinal))return _operations.TryPublish(committed);
        if(intent.Operation.StartsWith("imortal-root-custody-commit-v1:",StringComparison.Ordinal))return _custody.TryPublish(committed);
        return false;
    }
}
