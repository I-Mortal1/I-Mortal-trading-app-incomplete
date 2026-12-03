// I_Mortal staged current-snapshot client. No keys, tokens or generic HTTP.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

public sealed class I_MortalCurrentSnapshotClient : IAuthenticationCurrentSnapshotReaderV2
{
    private readonly I_MortalPublicExchange transport;
    private readonly SortedDictionary<string,string> scope;
    public I_MortalCurrentSnapshotClient(I_MortalEnrolledPublicChannel channel,I_MortalAdmissionScope scope)
    {this.scope=(scope??throw new ArgumentNullException(nameof(scope))).Snapshot();transport=new(channel,I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(this.scope)));}
    public async Task<byte[]> ReadCurrentAsync(byte[] exactCanonicalRequest,CancellationToken ct)
    {
        var receivedReply=false;
        try
        {
            ct.ThrowIfCancellationRequested();
            if(exactCanonicalRequest is not {Length:>0 and <=4096}) throw new FormatException();
            var original=exactCanonicalRequest.ToArray();var query=I_MortalPublicWire.AuthenticationRequest(original);
            var request=new SortedDictionary<string,string>(scope,StringComparer.Ordinal) {
                ["protocol"]="imortal-current-snapshot-channel-candidate-v1",["request"]=I_MortalPublicWire.Encode(original),["nonce"]=query["nonce"]
            };
            var wire=I_MortalPublicWire.Canonical(request);
            var received=await transport.Once("authentication-current-snapshot",wire,20000,ct).ConfigureAwait(false);receivedReply=true;
            var response=I_MortalPublicWire.Parse(received,20000);
            if(response.Count!=5 || response.GetValueOrDefault("protocol")!="imortal-current-snapshot-channel-candidate-result-v1" ||
                response.GetValueOrDefault("nonce")!=query["nonce"] || response.GetValueOrDefault("request_digest")!=I_MortalPublicWire.Digest(wire) ||
                response.GetValueOrDefault("status")!="available" || !response.ContainsKey("payload")) throw new FormatException();
            var payload=I_MortalPublicWire.Decode(response["payload"],12288);var pair=I_MortalPublicWire.Parse(payload,12288);
            if(pair.Count!=2 || !pair.ContainsKey("envelope") || !pair.ContainsKey("snapshot")) throw new FormatException();
            I_MortalPublicWire.Decode(pair["envelope"],4096);I_MortalPublicWire.Decode(pair["snapshot"],4096);
            // Existing AuthenticationCurrentFence MUST still authenticate the
            // signed envelope, exact query, snapshot and independent trust pins.
            // This transport/parser never turns a public response into a grant.
            return payload;
        }
        catch {if(receivedReply)transport.Retire();throw new InvalidOperationException("I_MORTAL_CURRENT_SNAPSHOT_DENIED_OR_UNCERTAIN");}
    }
}
