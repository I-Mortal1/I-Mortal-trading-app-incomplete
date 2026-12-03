using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IMortal.NativeDeviceSession;

public sealed class VerifiedDeviceSessionRequest
{
    internal VerifiedDeviceSessionRequest(string challengeId,string account,string agent,string device,string session,
        Guid registration,byte[] publicKey,byte[] message,long expiry)
    {ChallengeId=challengeId;AccountId=account;AgentId=agent;DeviceId=device;SessionId=session;RegistrationId=registration;publicKeyBytes=publicKey.ToArray();messageBytes=message.ToArray();ExpiresAt=expiry;}
    public string ChallengeId{get;} public string AccountId{get;} public string AgentId{get;} public string DeviceId{get;} public string SessionId{get;}
    public Guid RegistrationId{get;} public long ExpiresAt{get;}
    private readonly byte[] publicKeyBytes, messageBytes;
    internal byte[] PublicKey=>publicKeyBytes.ToArray(); internal byte[] Message=>messageBytes.ToArray();
    public byte[] GetPublicKeySpki()=>publicKeyBytes.ToArray();
    public byte[] GetMessage()=>messageBytes.ToArray();
}
