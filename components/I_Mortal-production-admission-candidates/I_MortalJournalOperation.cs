// I_Mortal unselected journal receiver operation candidate: public metadata only.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace IMortal.NativeDeviceSession.Server;

// Structural validation is NOT peer admission, current trust, durable replay,
// expiry authorization or permission to execute. The native factory must supply
// independently admitted scope; a caller-created scope never grants authority.
public sealed class I_MortalJournalOperation
{
    private readonly byte[] wire;
    public string Kind=>"unverified-journal-operation-not-authority";
    public string Operation {get;}
    public string Nonce {get;}
    public string? Id {get;}
    public string? RecordDigest {get;}
    public long? ExpiresAt {get;}
    public string ScopeFingerprint {get;}
    public string OperationDigest {get;}
    public byte[] CanonicalWire=>wire.ToArray();
    private I_MortalJournalOperation(SortedDictionary<string,string> value,byte[] exact,
        string fingerprint,long? expires)
    {
        wire=exact;Operation=value["operation"];Nonce=value["nonce"];
        Id=value.GetValueOrDefault("id");RecordDigest=value.GetValueOrDefault("digest");
        ExpiresAt=expires;ScopeFingerprint=fingerprint;OperationDigest=I_MortalPublicWire.Digest(exact);
    }
    public static I_MortalJournalOperation Parse(byte[] input,I_MortalAdmissionScope independentlyAdmittedScope)
    {
        try
        {
            if(input is not {Length:>0 and <=2048}||independentlyAdmittedScope is null)throw new FormatException();
            var exact=input.ToArray();var value=I_MortalPublicWire.Parse(exact,2048);
            var expected=independentlyAdmittedScope.Snapshot();
            foreach(var pair in expected)
                if(!value.TryGetValue(pair.Key,out var supplied)||supplied!=pair.Value)throw new FormatException();
            var operation=value.GetValueOrDefault("operation");
            if(operation is not ("check" or "begin" or "publish" or "consume" or "abandon"))throw new FormatException();
            var fields=new HashSet<string>(expected.Keys,StringComparer.Ordinal);
            fields.UnionWith(new[]{"protocol","operation","nonce"});
            if(operation!="check")fields.Add("id");
            if(operation is "begin" or "publish" or "consume")fields.Add("digest");
            if(operation is "begin" or "consume")fields.Add("expires_at");
            if(!fields.SetEquals(value.Keys)||value["protocol"]!="imortal-authentication-journal-candidate-v1"||
                !I_MortalPublicWire.Hex(value["nonce"]))throw new FormatException();
            if(operation!="check"&&!I_MortalPublicWire.Hex(value["id"]))throw new FormatException();
            if(operation is "begin" or "publish" or "consume")
                if(!I_MortalPublicWire.Hex(value["digest"]))throw new FormatException();
            long? expires=null;
            if(operation is "begin" or "consume")
            {
                if(!I_MortalPublicWire.Positive(value["expires_at"]))throw new FormatException();
                expires=long.Parse(value["expires_at"],NumberStyles.None,CultureInfo.InvariantCulture);
            }
            // No clock fallback: the admitted backend must independently verify
            // <=60-second expiry/currentness and exact durable state at effect.
            return new(value,exact,I_MortalPublicWire.Digest(I_MortalPublicWire.Canonical(expected)),expires);
        }
        catch{throw new InvalidOperationException("I_MORTAL_JOURNAL_OPERATION_DENIED");}
    }
}
