using IMortal.NativeDeviceSession;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

if(args is ["--scaling-npgsql-fixture",var socket])
{
    await ScalingNpgsqlFixtureChecks.Run(socket);return;
}

if (args is ["--verify-sql-capacity-metadata", var metadataPath])
{
    await GoogleSqlScalingChecks.CheckCapturedConfigurationAsync(metadataPath);
    return;
}

// Software keys below are cryptographic test fixtures, never device enrollment.
using var issuer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var device=ECDsa.Create(ECCurve.NamedCurves.nistP256);
var clock=new TestClock();var checks=0;
using var authority=new DeviceSessionAuthority(issuer.ExportSubjectPublicKeyInfo(),"https://wallet.example",clock);
var policy=new EnrollmentProofPolicy(authority,clock);
Dictionary<string,object> Lease(string nonce)=>new() {
 ["version"]=1,["audience"]="https://wallet.example",["nonce"]=nonce,
 ["accountId"]="account-a",["agentId"]="agent-a",["deviceId"]="device-a",["sessionId"]="session-a",
 ["registrationId"]="11111111-1111-4111-8111-111111111111",["publicKeySpki"]=Convert.ToBase64String(device.ExportSubjectPublicKeyInfo()),
 ["issuedAt"]=clock.Now,["expiresAt"]=clock.Now+60000,["hardwareVerified"]=true,["walletOwner"]=true };
byte[] Payload(Dictionary<string,object> values)=>JsonSerializer.SerializeToUtf8Bytes(values);
byte[] Sign(byte[] payload,ECDsa? signingKey=null)=>(signingKey??issuer).SignData(Encoding.UTF8.GetBytes(DeviceSessionAuthority.Domain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
VerifiedDeviceSession Login(){var payload=Payload(Lease(authority.BeginChallenge()));return authority.Accept(payload,Sign(payload));}
void ExpectRejected(Action action){try{action();}catch(Exception e)when(e is CryptographicException or JsonException or InvalidOperationException){checks++;return;}throw new Exception("Unsafe session accepted");}
async Task RejectProof(byte[] bytes,Func<VerifiedDeviceSession,CancellationToken,Task<bool>>? active=null,Func<VerifiedDeviceSession,byte[],CancellationToken,Task<byte[]>>? sign=null){try{await policy.ProveAsync(bytes,active??((_,_)=>Task.FromResult(true)),sign??Hardware);}catch(CryptographicException){checks++;return;}throw new Exception("Unsafe proof accepted");}
Task<byte[]> Hardware(VerifiedDeviceSession _,byte[] bytes,CancellationToken token)=>Task.FromResult(device.SignData(bytes,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
byte[] Challenge(VerifiedDeviceSession session,Action<SortedDictionary<string,object>>? change=null){var fields=new SortedDictionary<string,object>(StringComparer.Ordinal){["version"]=1,["accountId"]=session.AccountId,["agentId"]=session.AgentId,["ownerDeviceId"]=session.DeviceId,["sessionHash"]=session.EnrollmentSessionHash,["keyFingerprint"]=session.Fingerprint,["nonce"]=DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)),["issuedAt"]=clock.Now,["expiresAt"]=clock.Now+60000};change?.Invoke(fields);return Encoding.UTF8.GetBytes("I-MORTAL:TRADING-DEVICE-ENROLLMENT:V1\n"+JsonSerializer.Serialize(fields));}

var session=Login();if(authority.Current!=session)throw new Exception();checks++;
var copy=session.GetPublicKeySpki();copy[0]^=1;if(session.GetPublicKeySpki()[0]==copy[0])throw new Exception();checks++;
var proofBytes=Challenge(session);var proof=await policy.ProveAsync(proofBytes,(_,_)=>Task.FromResult(true),Hardware);
if(proof.Length!=64||!device.VerifyData(proofBytes,proof,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new Exception();checks++;
await RejectProof(proofBytes); // nonce replay
// Trusted native callbacks may yield or ignore cancellation; policy owns the checks.
var mutableChallenge=Challenge(session);var exactChallenge=mutableChallenge.ToArray();
var stableProof=await policy.ProveAsync(mutableChallenge,async (_,_)=>{
    await Task.Yield();Array.Fill(mutableChallenge,(byte)0);return true;
},Hardware);
if(!device.VerifyData(exactChallenge,stableProof,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
    throw new Exception("Challenge changed across authorization handoff");checks++;
foreach(var cancelDuringSigning in new[]{false,true})
{
    using var cancel=new CancellationTokenSource();var calls=0;var challenge=Challenge(session);var denied=false;
    try {
        await policy.ProveAsync(challenge,(_,_)=>{if(!cancelDuringSigning)cancel.Cancel();return Task.FromResult(true);},
            (_,bytes,_)=>{calls++;cancel.Cancel();return Hardware(session,bytes,default);},cancel.Token);
    } catch(OperationCanceledException){denied=true;}
    if(!denied||calls!=(cancelDuringSigning?1:0))throw new Exception("Cancellation crossed signing boundary");checks++;
    await RejectProof(challenge); // An interrupted attempt must stay burned.
}
var beforeExpiryCheck=clock.Now;var expiryCalls=0;
await RejectProof(Challenge(session),(_,_)=>{clock.Now+=60001;return Task.FromResult(true);},
    (_,bytes,_)=>{expiryCalls++;return Hardware(session,bytes,default);});
if(expiryCalls!=0)throw new Exception("Expired challenge reached signer");checks++;
clock.Now=beforeExpiryCheck;session=Login();
foreach(var expire in new[]{false,true})
{
    var activeCalls=0;var savedNow=clock.Now;
    await RejectProof(Challenge(session),(_,_)=>{
        if(++activeCalls==2){if(expire)clock.Now+=60001;else authority.Logout();}
        return Task.FromResult(true);
    });
    if(activeCalls!=2)throw new Exception("Final authorization was not exercised");checks++;
    clock.Now=savedNow;session=Login();
}


await RejectProof(Encoding.UTF8.GetBytes("I-MORTAL:TRADING-GRANT:V1\n{}"));
foreach(var field in new[]{"accountId","agentId","ownerDeviceId","sessionHash","keyFingerprint"})await RejectProof(Challenge(session,fields=>fields[field]="wrong"));
await RejectProof(Challenge(session,fields=>fields["extra"]="forbidden"));
await RejectProof(Challenge(session,fields=>fields["issuedAt"]=clock.Now+10000));
await RejectProof(Challenge(session),(_,_)=>Task.FromResult(false));
using(var wrong=ECDsa.Create(ECCurve.NamedCurves.nistP256))await RejectProof(Challenge(session),sign:(_,bytes,_)=>Task.FromResult(wrong.SignData(bytes,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
await RejectProof(Challenge(session),sign:(_,bytes,_)=>{authority.Logout();return Hardware(session,bytes,default);});
foreach(var change in new Action<Dictionary<string,object>>[]{p=>p["nonce"]="wrong",p=>p["audience"]="https://attacker.example",p=>p["hardwareVerified"]=false,p=>p["walletOwner"]=false,p=>p["expiresAt"]=clock.Now-1,p=>p["expiresAt"]=clock.Now+61000,p=>p["unexpected"]="forbidden",p=>p["registrationId"]=Guid.Empty.ToString("D")}){var payload=Lease(authority.BeginChallenge());change(payload);var wire=Payload(payload);ExpectRejected(()=>authority.Accept(wire,Sign(wire)));}
var accepted=Payload(Lease(authority.BeginChallenge()));authority.Accept(accepted,Sign(accepted));ExpectRejected(()=>authority.Accept(accepted,Sign(accepted)));
using(var impostor=ECDsa.Create(ECCurve.NamedCurves.nistP256)){var wire=Payload(Lease(authority.BeginChallenge()));ExpectRejected(()=>authority.Accept(wire,Sign(wire,impostor)));}
session=Login();clock.Now+=60000;if(authority.Current is not null)throw new Exception();checks++;
var activationChecks=await NativeActivationChecks.Run();
Console.WriteLine($"Passed {activationChecks} signed native activation checks. Synthetic Python/.NET vector; no live credentials.");
var deliveryChecks=await NativeDeliveryChecks.Run();
Console.WriteLine($"Passed {deliveryChecks} sealed native delivery checks. Synthetic Python/.NET vector; no hardware or live credentials.");
var scalingChecks=await ScalingChecks.Run();
Console.WriteLine($"Passed {scalingChecks} demand-priced scaling checks. Synthetic providers; no cloud mutation.");
var googleSqlChecks=await GoogleSqlScalingChecks.Run();
Console.WriteLine($"Passed {googleSqlChecks} Google SQL capacity executor checks. Synthetic responses; no cloud mutation.");
Console.WriteLine($"Scaling operator approval checks: {await ScalingOperatorApprovalChecks.Run()}");
Console.WriteLine($"Scaling approval review checks: {await ScalingApprovalReviewChecks.Run()}");
Console.WriteLine($"Scaling notification checks: {await ScalingNotificationChecks.Run()}");
Console.WriteLine($"Scaling PostgreSQL adapter checks: {await ScalingPostgresAdapterChecks.Run()}");
Console.WriteLine($"Google SQL connector checks: {await GoogleScalingSqlConnectorChecks.Run()}");
var workerScalingChecks=await GoogleWorkerScalingChecks.Run();
Console.WriteLine($"Passed {workerScalingChecks} attestation-gated Google worker scaling checks. Synthetic providers; no deployment or live signing.");
var sharedChecks=await SharedChallengeChecks.Run();
Console.WriteLine($"Passed {sharedChecks} shared challenge store checks. Synthetic providers; not production attestation.");
var protocolChecks=await ProtocolChecks.Run();
Console.WriteLine($"Passed {protocolChecks} native login protocol checks. No real account, hardware or network was used.");
Console.WriteLine($"Passed {checks} native session/proof policy checks. Software cryptographic fixtures only; no hardware enrollment or live trading.");
sealed class TestClock:TimeProvider {public long Now=1700000000000;public override DateTimeOffset GetUtcNow()=>DateTimeOffset.FromUnixTimeMilliseconds(Now);}

