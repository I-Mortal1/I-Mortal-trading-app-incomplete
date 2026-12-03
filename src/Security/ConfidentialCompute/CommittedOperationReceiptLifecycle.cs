namespace IMortal.TrustBroker.Security.ConfidentialCompute;

/// <summary>
/// Protected receipt publisher. Implementations must resolve the exact canonical
/// operation from the independent authority, sign its public receipt with the
/// enrolled root receipt key, and durably publish it under a single-use request.
/// The caller must never supply receipt claims or a digest to be signed here.
/// </summary>
public interface ICommittedOperationReceiptPublisher
{
    bool TryPublish(AuthorizationCommit committed);
}

/// <summary>
/// Connects receipt issuance to the original root's commit boundary. It cannot
/// turn a Satisfied result, caller flag, or new operation into a receipt. The
/// inner lifecycle remains the independently authenticated durable authority.
/// Publisher failure burns the commit and returns denial; no retry/reset exists.
/// </summary>
public sealed class CommittedOperationReceiptLifecycle : IAuthorizationLifecycle
{
    private readonly IAuthorizationLifecycle _authority;
    private readonly ICommittedOperationReceiptPublisher _publisher;

    public CommittedOperationReceiptLifecycle(IAuthorizationLifecycle authority,
        ICommittedOperationReceiptPublisher publisher)
    {
        _authority = authority ?? throw new ArgumentNullException(nameof(authority));
        _publisher = publisher ?? throw new ArgumentNullException(nameof(publisher));
    }

    public bool TryIssue(RootEvaluationRequest request, out IssuedAuthorization? issued)
    {
        issued = null;
        try { return _authority.TryIssue(request, out issued); }
        catch { issued = null; return false; }
    }

    public bool IsCurrent(IssuedAuthorization issued)
    {
        try { return _authority.IsCurrent(issued); }
        catch { return false; }
    }

    public bool TryBeginProofAttempt(IssuedAuthorization issued)
    {
        try { return _authority.TryBeginProofAttempt(issued); }
        catch { return false; }
    }

    public bool TryCommit(AuthorizationCommit commit)
    {
        try
        {
            // AuthorizationCommit is constructed only by the root after its
            // independent TEE, workload, user/developer gates have passed.
            if (commit is null || !_authority.TryCommit(commit)) return false;
            return _publisher.TryPublish(commit);
        }
        catch { return false; }
    }
}
