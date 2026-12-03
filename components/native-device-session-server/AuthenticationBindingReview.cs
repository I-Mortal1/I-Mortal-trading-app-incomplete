using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using IMortal.NativeDeviceSession;

namespace IMortal.NativeDeviceSession.Server;

// I_Mortal public consistency comparison. NOT an attestation, current registry
// lease or authorization grant. Cannot be passed to the v1 device session issuer.
public sealed class AuthenticationBindingReview
{
    private static readonly string[] Fields=["account","agent_fingerprint","authentication_fingerprint","authority_epoch",
        "device","key_version","manual_fingerprint","original_fingerprint","platform","protocol","registry_revision",
        "scope","status","tenant","transaction_approval_fingerprint"];
    private static readonly string[] Bindings=["tenant","account","device","key_version","original_fingerprint",
        "authentication_fingerprint","authority_epoch","scope"];
    private static readonly string[] Roles=["original_fingerprint","authentication_fingerprint",
        "transaction_approval_fingerprint","manual_fingerprint","agent_fingerprint"];
    public string Kind=>"unverified-authentication-binding-review";
    public AuthenticationEnrollmentCandidate Candidate { get; }
    public IReadOnlyDictionary<string,string> Snapshot { get; }
    private AuthenticationBindingReview(AuthenticationEnrollmentCandidate candidate,Dictionary<string,string> snapshot)
    {Candidate=candidate;Snapshot=new ReadOnlyDictionary<string,string>(snapshot);}
    private static bool Positive(string value)=>Regex.IsMatch(value,"\\A[1-9][0-9]{0,15}\\z",RegexOptions.CultureInvariant)&&
        long.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out var number)&&number<=9007199254740991L;

    public static AuthenticationBindingReview Compare(ReadOnlySpan<byte> candidateWire,ReadOnlySpan<byte> snapshotWire)
    {
        try
        {
            if(candidateWire.Length is <1 or >4096||snapshotWire.Length is <1 or >4096)throw new FormatException();
            // Snapshot both inputs before parsing, retaining no caller-owned bytes.
            var candidateCopy=candidateWire.ToArray();var snapshotCopy=snapshotWire.ToArray();
            var candidate=AuthenticationEnrollmentCandidate.Parse(candidateCopy);
            using var document=JsonDocument.Parse(snapshotCopy,new JsonDocumentOptions{MaxDepth=4});
            if(document.RootElement.ValueKind!=JsonValueKind.Object)throw new FormatException();
            var properties=document.RootElement.EnumerateObject().ToArray();
            if(!properties.Select(p=>p.Name).SequenceEqual(Fields)||
                properties.Any(p=>p.Value.ValueKind!=JsonValueKind.String))throw new FormatException();
            var state=properties.ToDictionary(p=>p.Name,p=>p.Value.GetString()!,StringComparer.Ordinal);
            if(state["protocol"]!="imortal-authentication-binding-snapshot-v2"||state["status"]!="active"||
                state["platform"] is not ("windows" or "linux" or "android" or "ios" or "macos")||
                !Positive(state["registry_revision"])||!Positive(state["authority_epoch"]))throw new FormatException();
            var fingerprints=Roles.Select(role=>state[role]).ToArray();
            bool ValidFingerprint(string value)=>Regex.IsMatch(value,"\\A[a-f0-9]{64}\\z",RegexOptions.CultureInvariant)&&value!=new string('0',64);
            if(fingerprints.Take(2).Any(value=>!ValidFingerprint(value)))throw new FormatException();
            var assigned=fingerprints.Where(value=>value!="unassigned").ToArray();
            if(assigned.Any(value=>!ValidFingerprint(value))||assigned.Distinct(StringComparer.Ordinal).Count()!=assigned.Length)throw new FormatException();
            if(Bindings.Any(key=>candidate.Record[key]!=state[key]))throw new FormatException();
            // All surviving values are restricted ASCII; exact canonical JSON is
            // checked after semantic restrictions to reject escapes/whitespace.
            var canonical=JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,string>(state,StringComparer.Ordinal));
            if(!canonical.AsSpan().SequenceEqual(snapshotCopy))throw new FormatException();
            return new(candidate,state);
        }
        catch { throw new FormatException("AUTHENTICATION_BINDING_REVIEW_DENIED"); }
    }
}
