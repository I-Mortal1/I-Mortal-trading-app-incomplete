// I_Mortal protected managed consumer candidate; NOT an enrolled channel implementation.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

// Instantiate only inside an independently admitted factory. Never an app/model API.
internal sealed class I_MortalClockRetirementChannelClient
{
    private const string Purpose="imortal-clock-retirement-v1";
    private const string Error="I_MORTAL_CLOCK_MANAGED_CHANNEL_DENIED_OR_UNCERTAIN";
    private static readonly string[] ScopeFields={"account_digest","device_digest","session_digest","authority_namespace","runtime_digest","policy_digest","store_epoch"};
    private readonly I_MortalPublicExchange transport;
    private readonly byte[] exact;
    private readonly SortedDictionary<string,string> scope;
    private readonly string innerDigest;
    private readonly string outerDigest;
    private int attempted;

    internal I_MortalClockRetirementChannelClient(I_MortalEnrolledPublicChannel channel,
        I_MortalAdmissionScope independentlyAdmittedScope,byte[] independentlyPinnedRequest)
    {
        try
        {
            if(independentlyAdmittedScope is null || independentlyPinnedRequest is not {Length:>0 and <=4096})throw new FormatException();
            scope=independentlyAdmittedScope.Snapshot();exact=independentlyPinnedRequest.ToArray();
            var frame=I_MortalPublicWire.Parse(exact,4096);
            var fields=ScopeFields.Concat(new[]{"protocol","purpose","scope_digest","inner_request_digest","inner_wire"}).ToHashSet(StringComparer.Ordinal);
            if(!fields.SetEquals(frame.Keys) || ScopeFields.Any(key=>frame[key]!=scope[key]) ||
                frame["protocol"]!="imortal-clock-retirement-channel-request-v1" || frame["purpose"]!=Purpose ||
                frame["scope_digest"]!=independentlyAdmittedScope.Fingerprint)throw new FormatException();
            var inner=I_MortalPublicWire.Decode(frame["inner_wire"],2048);
            innerDigest=I_MortalPublicWire.Digest(inner);outerDigest=I_MortalPublicWire.Digest(exact);
            if(frame["inner_request_digest"]!=innerDigest)throw new FormatException();
            if(channel is null || channel.EnrolledScopeDigest!=independentlyAdmittedScope.Fingerprint)throw new FormatException();
            transport=new(channel,independentlyAdmittedScope.Fingerprint);
        }
        catch {throw new InvalidOperationException(Error);}
    }

    internal async Task<byte[]> ExchangeAsync(CancellationToken ct)
    {
        // Cancellation before admission does not consume the one-use object.
        ct.ThrowIfCancellationRequested();
        if(Interlocked.Exchange(ref attempted,1)!=0)throw new InvalidOperationException(Error);
        try
        {
            var reply=await transport.Once(Purpose,exact,4096,ct).ConfigureAwait(false);
            var frame=I_MortalPublicWire.Parse(reply,4096);
            var fields=ScopeFields.Concat(new[]{"protocol","purpose","scope_digest","request_digest","inner_request_digest","inner_reply"}).ToHashSet(StringComparer.Ordinal);
            if(!fields.SetEquals(frame.Keys) || ScopeFields.Any(key=>frame[key]!=scope[key]) ||
                frame["protocol"]!="imortal-clock-retirement-channel-reply-v1" || frame["purpose"]!=Purpose ||
                frame["scope_digest"]!=I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(scope)) ||
                frame["request_digest"]!=outerDigest || frame["inner_request_digest"]!=innerDigest)throw new FormatException();
            _=I_MortalPublicWire.Decode(frame["inner_reply"],2048);
            // Outer consistency only: the protected caller must still run the exact
            // inner retirement verifier with independent trusted time/currentness.
            return reply.ToArray();
        }
        catch {transport.Retire();throw new InvalidOperationException(Error);}
    }
}
