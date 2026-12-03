using IMortal.DeviceKeys;
using System.Runtime.Versioning;

namespace IMortal.NativeSessionStorage;

// Retired registration-identity adapters retain compatibility metadata only.
// They cannot sign. Independent authentication-role enrollment is required.
public abstract class NativeRecipientSigningKey
{
    internal NativeRecipientSigningKey() { }
    internal abstract byte[] PublicKey();
    internal abstract Task<byte[]> SignAsync(byte[] message,CancellationToken ct);
    public override string ToString()=>"NativeRecipientSigningKey [redacted]";
}

[SupportedOSPlatform("windows")]
public sealed class WindowsNativeRecipientSigningKey : NativeRecipientSigningKey
{
    private readonly WindowsTpmRegistrationKey key;
    public WindowsNativeRecipientSigningKey(Guid registrationId)
    {
        if(registrationId==Guid.Empty)throw new ArgumentException("Existing registration required.");
        key=new(registrationId);
    }
    internal override byte[] PublicKey()=>key.GetPublicIdentity().PublicKeySpki;
    internal override Task<byte[]> SignAsync(byte[] message,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        throw new InvalidOperationException("AUTHENTICATION_KEY_ROLE_ENROLLMENT_REQUIRED");
    }
}

[SupportedOSPlatform("linux")]
public sealed class LinuxNativeRecipientSigningKey : NativeRecipientSigningKey
{
    private readonly LinuxTpmRegistrationKey key;
    private readonly byte[] publicKey,parentName;
    private readonly string parentContext,parentSession;
    private readonly Func<string> satisfiedSigningPolicySession;
    public LinuxNativeRecipientSigningKey(string privateStorageRoot,Guid registrationId,
        byte[] enrolledSigningSpki,string authenticatedParentContext,byte[] expectedParentName,
        string parentAuthorizationSession,Func<string> satisfiedSigningPolicySession)
    {
        if(registrationId==Guid.Empty || !Path.IsPathFullyQualified(privateStorageRoot) ||
            !Path.IsPathFullyQualified(authenticatedParentContext) || !Path.IsPathFullyQualified(parentAuthorizationSession) ||
            expectedParentName.Length!=34 || expectedParentName[0]!=0 || expectedParentName[1]!=11)
            throw new ArgumentException("Verified native TPM enrollment required.");
        publicKey=enrolledSigningSpki.ToArray();parentName=expectedParentName.ToArray();
        parentContext=authenticatedParentContext;parentSession=parentAuthorizationSession;
        this.satisfiedSigningPolicySession=satisfiedSigningPolicySession??throw new ArgumentNullException(nameof(satisfiedSigningPolicySession));
        key=new(privateStorageRoot,registrationId);
    }
    internal override byte[] PublicKey()=>publicKey.ToArray();
    internal override Task<byte[]> SignAsync(byte[] message,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        throw new InvalidOperationException("AUTHENTICATION_KEY_ROLE_ENROLLMENT_REQUIRED");
    }
}
