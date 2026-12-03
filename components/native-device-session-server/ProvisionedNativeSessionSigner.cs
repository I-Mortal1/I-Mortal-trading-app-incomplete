using System.Security.Cryptography;
using System.Text;
using IMortal.NativeDeviceSession;

namespace IMortal.NativeDeviceSession.Server;

// The hosting key provider owns this ECDsa handle (for example, a separately
// provisioned server CNG/HSM key). Never pass a user device/wallet owner key here.
// No key is generated, exported privately, loaded from a browser or persisted.
public sealed class ProvisionedNativeSessionSigner:INativeSessionIssuerSigner
{
    private readonly ECDsa key;
    private readonly byte[] publicKey;
    private readonly object gate=new();
    private static readonly byte[][] Domains=[Encoding.UTF8.GetBytes(NativeDeviceSessionIssuer.RequestDomain),Encoding.UTF8.GetBytes(DeviceSessionAuthority.Domain)];
    public ProvisionedNativeSessionSigner(ECDsa provisionedServerSigningKey)
    {
        key=provisionedServerSigningKey??throw new ArgumentNullException(nameof(provisionedServerSigningKey));
        if(key.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7")throw new CryptographicException("Provisioned P256 server signing key required.");
        publicKey=key.ExportSubjectPublicKeyInfo();
    }
    public bool IsAvailable=>false;
    public byte[] PublicKeySpki=>publicKey.ToArray();
    public Task<byte[]> SignAsync(byte[] exactMessage,CancellationToken ct)
    {
        NativeSessionJitGate.RequireAccepted();
        ct.ThrowIfCancellationRequested();
        if(exactMessage is null||exactMessage.Length>12288)throw new CryptographicException("Unsupported server signing domain.");
        var message=exactMessage.ToArray();
        byte[]? signature=null;
        try
        {
            if(!Domains.Any(domain=>message.AsSpan().StartsWith(domain)))throw new CryptographicException("Unsupported server signing domain.");
            lock(gate)
            {
                // Lock contention must not preserve stale signing admission.
                ct.ThrowIfCancellationRequested();
                NativeSessionJitGate.RequireAccepted();
                ct.ThrowIfCancellationRequested();
                signature=key.SignData(message,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            NativeSessionJitGate.RequireAccepted();
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(signature);
        }
        catch
        {
            if(signature is not null)CryptographicOperations.ZeroMemory(signature);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(message); }
    }
}
