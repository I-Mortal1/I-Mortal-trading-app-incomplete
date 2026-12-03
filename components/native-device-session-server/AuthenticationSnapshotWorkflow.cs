namespace IMortal.NativeDeviceSession.Server;

// I_Mortal consumed PUBLIC review only, not enrollment, session or JIT authority.
public sealed class ConsumedAuthenticationSnapshotReview
{
    public string Kind=>"consumed-signature-checked-snapshot-not-enrollment-authority";
    public AuthenticationBindingReview Review { get; }
    public long ExpiresAt { get; }
    internal ConsumedAuthenticationSnapshotReview(AuthenticationSnapshotSignatureCheck check)
    {Review=check.Review;ExpiresAt=check.ExpiresAt;}
}

// Shared server composition for all five native clients. Pins are constructor-
// owned snapshots from accepted host configuration, never request-selected.
public sealed class AuthenticationSnapshotWorkflow
{
    private readonly AuthenticationRequestReplayStore replay;
    private readonly byte[] registryPin,trustPin;
    private readonly SemaphoreSlim inFlight;
    public AuthenticationSnapshotWorkflow(AuthenticationRequestReplayStore replay,byte[] registrySpki,byte[] trustSpki,int maximumInflight=8)
    {
        if(maximumInflight is <1 or >32)throw new InvalidOperationException("AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED");
        this.replay=replay??throw new ArgumentNullException(nameof(replay));
        registryPin=Copy(registrySpki,91);trustPin=Copy(trustSpki,91);
        if(registryPin.Length!=91||trustPin.Length!=91||registryPin.AsSpan().SequenceEqual(trustPin))
            throw new InvalidOperationException("AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED");
        inFlight=new SemaphoreSlim(maximumInflight,maximumInflight);
    }
    private static byte[] Copy(byte[] wire,int maximum=4096)
    {
        if(wire is null||wire.Length<1||wire.Length>maximum)throw new InvalidOperationException("AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED");
        return wire.ToArray();
    }
    public async Task<ConsumedAuthenticationSnapshotReview> CompleteAsync(string id,string expectedDigest,
        byte[] candidateWire,byte[] snapshotWire,byte[] envelopeWire,CancellationToken ct)
    {
        if(ct.IsCancellationRequested||!inFlight.Wait(0))throw new InvalidOperationException("AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED");
        CancellationTokenSource? operation=null;
        Task<byte[]>? pending=null;
        var started=System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            operation=CancellationTokenSource.CreateLinkedTokenSource(ct);
            operation.CancelAfter(TimeSpan.FromSeconds(5));
            byte[]? candidate=null,snapshot=null,envelope=null;
            try{candidate=Copy(candidateWire);snapshot=Copy(snapshotWire);envelope=Copy(envelopeWire);}
            catch{/* Malformed response must still burn the outstanding attempt. */}
            pending=replay.ConsumeAsync(id,expectedDigest,operation.Token);
            var request=await pending.WaitAsync(TimeSpan.FromSeconds(5),operation.Token);
            if(candidate is null||snapshot is null||envelope is null)throw new InvalidOperationException();
            operation.Token.ThrowIfCancellationRequested();
            var check=AuthenticationSnapshotSignatureCheck.Check(candidate,snapshot,envelope,request,registryPin,trustPin);
            operation.Token.ThrowIfCancellationRequested();
            if(System.Diagnostics.Stopwatch.GetElapsedTime(started)>=TimeSpan.FromSeconds(5))throw new InvalidOperationException();
            return new(check); // No request bytes/nonce, session or signer capability.
        }
        catch{throw new InvalidOperationException("AUTHENTICATION_SNAPSHOT_WORKFLOW_DENIED");}
        finally
        {
            // A timed-out store call may ignore cancellation. Do not free its
            // capacity or dispose its token source until that exact call settles.
            // No retry/session/result is issued by this cleanup continuation.
            if(pending is {IsCompleted:false})
            {
                _=pending.ContinueWith(completed=>
                {
                    _=completed.Exception; // Observe a late backend fault.
                    operation?.Dispose();
                    inFlight.Release();
                },CancellationToken.None,TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
            }
            else
            {
                operation?.Dispose();
                inFlight.Release();
            }
        }
    }
}
