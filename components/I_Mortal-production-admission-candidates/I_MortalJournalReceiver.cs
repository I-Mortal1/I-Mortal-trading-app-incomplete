// I_Mortal unselected journal receiver bridge: no durable service or authority.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

// Trusted admitted backend composition ONLY, not an app/model endpoint/listener.
// Native ingress must authenticate the actual caller and exact enrolled scope.
// The independent native journal must atomically enforce request-nonce replay,
// operation ownership, <=60-second expiry/currentness, terminal state and durable
// checkpoint/fencing evidence before acknowledging. No implementation is supplied.
public sealed class I_MortalJournalReceiver
{
    private readonly I_MortalAdmissionScope scope;
    private readonly I_MortalPublicExchange journal;
    public I_MortalJournalReceiver(I_MortalEnrolledPublicChannel nativeJournal,I_MortalAdmissionScope independentlyAdmittedScope)
    {
        scope=independentlyAdmittedScope??throw new ArgumentNullException(nameof(independentlyAdmittedScope));
        journal=new(nativeJournal,scope.Fingerprint);
    }
    public async Task<byte[]> HandleAsync(byte[] input,CancellationToken ct)
    {
        var receivedReply=false;
        try
        {
            ct.ThrowIfCancellationRequested();
            var operation=I_MortalJournalOperation.Parse(input,scope);
            // Dedicated backend purpose differs from the incoming journal client
            // route. Never use a caller-selected route or loop back to ingress.
            var received=await journal.Once("authentication-journal-execute",operation.CanonicalWire,2048,ct).ConfigureAwait(false);
            receivedReply=true;
            var result=I_MortalPublicWire.Parse(received,2048);
            if(result.Count!=4||result.GetValueOrDefault("protocol")!="imortal-authentication-journal-candidate-result-v1"||
                result.GetValueOrDefault("nonce")!=operation.Nonce||result.GetValueOrDefault("request_digest")!=operation.OperationDigest||
                result.GetValueOrDefault("status")!=(operation.Operation=="check"?"current":"committed"))throw new FormatException();
            ct.ThrowIfCancellationRequested();
            // A canonical acknowledgment is PUBLIC metadata, not independent
            // proof of trust/durability. The native channel must verify those
            // properties before returning. No signing/session/JIT grant here.
            return received.ToArray();
        }
        catch
        {
            if(receivedReply)journal.Retire();
            throw new InvalidOperationException("I_MORTAL_JOURNAL_RECEIVER_DENIED_OR_UNCERTAIN");
        }
    }
}
