using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession;

// I_Mortal syntax-only PUBLIC candidate. Never a verified device or signing grant.
// Shared by Windows/Linux and server; no original key access or private operations.
public sealed class AuthenticationEnrollmentCandidate
{
    public string Kind => "unverified-authentication-enrollment-candidate";
    public IReadOnlyDictionary<string,string> Record { get; }
    private AuthenticationEnrollmentCandidate(Dictionary<string,string> record) =>
        Record = new ReadOnlyDictionary<string,string>(record);

    private const string Id = "([A-Za-z0-9_-]{1,64})";
    private static readonly Regex Wire = new(
        "\\A\\{\"account\":\""+Id+"\",\"authentication_fingerprint\":\"([a-f0-9]{64})\",\"authority_epoch\":\"([1-9][0-9]{0,15})\",\"device\":\""+Id+
        "\",\"key_version\":\""+Id+"\",\"original_fingerprint\":\"([a-f0-9]{64})\",\"protocol\":\"imortal-authentication-enrollment-v2\",\"public_spki\":\"([A-Za-z0-9_-]{122})\",\"role\":\"account_authentication\",\"scope\":\"(treasury/[A-Za-z0-9_/-]{1,340})\",\"tenant\":\""+Id+"\"\\}\\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(100));

    public static AuthenticationEnrollmentCandidate Parse(ReadOnlySpan<byte> wire)
    {
        try
        {
            if(wire.Length is <1 or >4096) throw new FormatException();
            var text = new UTF8Encoding(false,true).GetString(wire);
            var match = Wire.Match(text);
            if(!match.Success) throw new FormatException();
            string G(int index) => match.Groups[index].Value;
            var account=G(1);var fingerprint=G(2);var epoch=G(3);var device=G(4);
            var version=G(5);var original=G(6);var encoded=G(7);var scope=G(8);var tenant=G(9);
            if(!long.TryParse(epoch,out var parsedEpoch)||parsedEpoch>9007199254740991L||
                original==new string('0',64)||original==fingerprint||scope!=$"treasury/{tenant}/{account}/account_authentication/{device}/{version}")throw new FormatException();
            var spki=Convert.FromBase64String(encoded.Replace('-','+').Replace('_','/')+"==");
            if(spki.Length!=91||!spki.AsSpan(0,27).SequenceEqual(Convert.FromHexString("3059301306072a8648ce3d020106082a8648ce3d03010703420004"))||
                Convert.ToBase64String(spki).TrimEnd('=').Replace('+','-').Replace('/','_')!=encoded||
                Convert.ToHexStringLower(SHA256.HashData(spki))!=fingerprint)throw new FormatException();
            using var key=ECDsa.Create();key.ImportSubjectPublicKeyInfo(spki,out var used);
            if(used!=spki.Length||!key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))throw new FormatException();
            return new(new(StringComparer.Ordinal){["account"]=account,["authentication_fingerprint"]=fingerprint,
                ["authority_epoch"]=epoch,["device"]=device,["key_version"]=version,["original_fingerprint"]=original,
                ["protocol"]="imortal-authentication-enrollment-v2",["public_spki"]=encoded,["role"]="account_authentication",
                ["scope"]=scope,["tenant"]=tenant});
        }
        catch { throw new FormatException("AUTHENTICATION_ENROLLMENT_INVALID"); }
    }
}
