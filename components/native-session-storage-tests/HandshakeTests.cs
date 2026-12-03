using IMortal.NativeDeviceSession;
using IMortal.NativeSessionStorage;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

// Software signing/encryption fixtures only; real protocol and encrypted SQLite.
internal static class HandshakeTests
{
    private static int checks;
    private static void Assert(bool value){if(!value)throw new Exception("Handshake invariant failed.");checks++;}
    private static async Task Deny(Func<Task> action)
    {try{await action();}catch(CryptographicException){checks++;return;}throw new Exception("Unsafe handshake accepted.");}
    private static void Deny(Action action, string? expectedMessage = null)
    {try{action();}catch(CryptographicException error) when(expectedMessage is null || error.Message == expectedMessage){checks++;return;}throw new Exception("Unsafe handshake accepted.");}
    internal static void RunStorageIssuerPreflight()
    {
        foreach (var issuerLength in new[] { 0, 257 })
        {
            var currentnessCalls = 0;
            Deny(() => new NativeStorageProfile(new byte[issuerLength], "https://wallet.example",
                new string('a', 64), new string('b', 64), () => { currentnessCalls++; return true; }), "Invalid issuer key.");
            Assert(currentnessCalls == 0);
        }
    }
    internal static async Task RunRecipientKeyPreflightAsync()
    {
        foreach (var recipientKeyLength in new[] { 0, 257 })
        {
            await Case(async f =>
            {
                await using var handshake = f.Handshake();
                var signer = new InvalidRecipientKey(recipientKeyLength);
                await Deny(() => handshake.SignRecipientAsync(signer));
                Assert(signer.PublicKeyCalls == 1 && signer.SignCalls == 0);
            });
        }
    }
    public static async Task<int> Run()
    {
        RunStorageIssuerPreflight();
        await RunRecipientKeyPreflightAsync();
        await Case(async f=>{
            await using var h=f.Handshake();var request=h.GetRecipientRequestBytes();
            var proof=h.GetRecipientProofMessage();Assert(Encoding.ASCII.GetString(proof).StartsWith("I-MORTAL:NATIVE-SESSION-RECIPIENT:V1\n"));
            var receipt=await h.AcceptDeliveryAsync(f.Envelope(request));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Pending);
            Assert(receipt.Acknowledgement==Convert.ToBase64String(HMACSHA256.HashData(f.Token,Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-STORED:V1\n"+receipt.EnvelopeDigest))));
            var (payload,signature)=f.Activation(h.GetActivationRequestBytes(),receipt);
            var active=await h.AcceptActivationAsync(payload,signature);Assert(active.AccountRef==f.Subject["account_ref"]);Assert(f.Store.Inspect().Stage==NativeCredentialStage.Active);
            await h.DisposeAsync();Assert(f.Store.Inspect().Stage==NativeCredentialStage.Active);
            Deny(()=>h.GetRecipientRequestBytes());Assert(!h.ToString().Contains(Convert.ToBase64String(f.Token)));
        });
        await Case(async f=>{
            await using var h=f.Handshake();await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));
            await h.DisposeAsync();Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
        });
        await Case(async f=>{
            await using var h=f.Handshake();var receipt=await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));
            var (payload,signature)=f.Activation(h.GetActivationRequestBytes(),receipt);signature[0]^=1;
            await Deny(()=>h.AcceptActivationAsync(payload,signature));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
            await Deny(()=>h.AcceptActivationAsync(payload,signature));
        });
        await Case(async f=>{
            await using var h=f.Handshake();var wire=f.Envelope(h.GetRecipientRequestBytes());wire[^2]^=1;
            await Deny(()=>h.AcceptDeliveryAsync(wire));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
            await Deny(()=>h.AcceptDeliveryAsync(wire));
        });
        await RunChannelLossDuringActivationAsync();
        await Case(async f=>{
            await using var h=f.Handshake();await Deny(()=>h.AcceptActivationAsync(new byte[1],new byte[64]));
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
            await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Pending);
        });
        await Case(async f=>{
            await using var h=f.Handshake();var wire=f.Envelope(h.GetRecipientRequestBytes());await h.AcceptDeliveryAsync(wire);
            await Deny(()=>h.AcceptDeliveryAsync(wire));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Pending);
        });
        await Case(async f=>{
            await using var h=f.Handshake();await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));
            f.Allowed=false;Deny(()=>h.GetActivationRequestBytes());
            await Deny(()=>h.AcceptActivationAsync(new byte[1],new byte[64]));f.Allowed=true;Assert(f.Store.Inspect().Stage!=NativeCredentialStage.Active);
        });
        await Case(async f=>{
            await using var h=f.Handshake();var wire=f.Envelope(h.GetRecipientRequestBytes());f.Clock.Seconds+=60;
            await Deny(()=>h.AcceptDeliveryAsync(wire));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
        });
        await Case(async f=>{
            await using var h=f.Handshake();f.Clock.Seconds-=1;Deny(()=>h.GetRecipientRequestBytes());
        });
        await Case(async f=>{
            using var foreign=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Deny(()=>new NativeSessionHandshake(f.Store,foreign.ExportSubjectPublicKeyInfo(),f.Audience,f.Subject,f.Commit,1,new string('f',64),f.Clock.Seconds+60,()=>true,f.Clock));
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);await Task.CompletedTask;
        });
        await Case(async f=>{
            var changed=f.Subject.ToDictionary(x=>x.Key,x=>x.Value);changed["device_ref"]=new string('9',64);
            Deny(()=>new NativeSessionHandshake(f.Store,f.PublicKey,f.Audience,changed,f.Commit,1,new string('f',64),f.Clock.Seconds+60,()=>true,f.Clock));await Task.CompletedTask;
        });
        await Case(async f=>{
            await using var h=f.Handshake();var wire=f.Envelope(h.GetRecipientRequestBytes());
            var blocked=false;f.Protection.AfterProtect=()=>{Deny(()=>h.GetRecipientRequestBytes());blocked=true;};
            await h.AcceptDeliveryAsync(wire);f.Protection.AfterProtect=null;Assert(blocked);
        });
        await Case(async f=>{
            await using var h=f.Handshake();var receipt=await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));
            var (payload,signature)=f.Activation(h.GetActivationRequestBytes(),receipt);f.Clock.Seconds+=31;
            await Deny(()=>h.AcceptActivationAsync(payload,signature));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
        });
        await Case(async f=>{
            var context=f.Subject.ToDictionary(x=>x.Key,x=>x.Value);var issuer=f.PublicKey.ToArray();
            await using var h=new NativeSessionHandshake(f.Store,issuer,f.Audience,context,f.Commit,1,new string('f',64),f.Clock.Seconds+60,()=>true,f.Clock);
            context["account_ref"]=new string('9',64);Array.Fill(issuer,(byte)0);
            var receipt=await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));var (payload,signature)=f.Activation(h.GetActivationRequestBytes(),receipt);
            await h.AcceptActivationAsync(payload,signature);Assert(f.Store.Inspect().Stage==NativeCredentialStage.Active);
        });
        await Case(async f=>{
            await using var h=f.Handshake();var receipt=await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));
            var (payload,signature)=f.Activation(h.GetActivationRequestBytes(),receipt);await h.AcceptActivationAsync(payload,signature);
            await Deny(()=>h.AcceptActivationAsync(payload,signature));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Active);
        });
        await Case(async f=>{
            await using var h=f.Handshake();using var cancellation=new CancellationTokenSource();
            var wire=f.Envelope(h.GetRecipientRequestBytes());f.Protection.AfterProtect=()=>cancellation.Cancel();
            await Deny(()=>h.AcceptDeliveryAsync(wire,cancellation.Token));f.Protection.AfterProtect=null;
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
            await Deny(()=>h.AcceptDeliveryAsync(wire));
        });
        await Case(async f=>{
            using var signer=new ProofKey();await using var h=f.Handshake(signer.Fingerprint);
            var message=h.GetRecipientProofMessage();var proof=await h.SignRecipientAsync(signer);
            Assert(signer.Calls==1 && signer.Key.VerifyData(message,proof,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            Assert(signer.LastProof!.All(x=>x==0)); // Borrowed signer buffer wiped.
            await Deny(()=>h.SignRecipientAsync(signer));Assert(signer.Calls==1);
            await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Pending);
        });
        await Case(async f=>{
            using var signer=new ProofKey();await using var h=f.Handshake();
            await Deny(()=>h.SignRecipientAsync(signer));Assert(signer.Calls==0);
            Deny(()=>h.GetRecipientRequestBytes());
        });
        await Case(async f=>{
            using var signer=new ProofKey();signer.AfterSign=()=>signer.LastProof![0]^=1;
            await using var h=f.Handshake(signer.Fingerprint);await Deny(()=>h.SignRecipientAsync(signer));
            Assert(signer.Calls==1 && signer.LastProof!.All(x=>x==0));await Deny(()=>h.SignRecipientAsync(signer));
        });
        await Case(async f=>{
            using var signer=new ProofKey();using var cancel=new CancellationTokenSource();signer.AfterSign=()=>cancel.Cancel();
            await using var h=f.Handshake(signer.Fingerprint);await Deny(()=>h.SignRecipientAsync(signer,cancel.Token));
            Assert(signer.LastProof!.All(x=>x==0));Deny(()=>h.GetRecipientRequestBytes());
        });
        await Case(async f=>{
            using var signer=new ProofKey();signer.AfterSign=()=>f.Allowed=false;
            await using var h=f.Handshake(signer.Fingerprint);await Deny(()=>h.SignRecipientAsync(signer));
            f.Allowed=true;Assert(signer.LastProof!.All(x=>x==0));Deny(()=>h.GetRecipientRequestBytes());
        });
        await Case(async f=>{
            using var signer=new ProofKey();await using var h=f.Handshake(signer.Fingerprint);
            signer.AfterSign=()=>Deny(()=>h.GetRecipientRequestBytes());
            await h.SignRecipientAsync(signer);Assert(signer.Calls==1);
        });
        await Case(async f=>{
            using var signer=new ProofKey();var entered=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            signer.Hold=async()=>{entered.SetResult();await release.Task;};
            await using var h=f.Handshake(signer.Fingerprint);var signing=h.SignRecipientAsync(signer);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var closing=h.DisposeAsync().AsTask();release.SetResult();
            await Deny(()=>signing);await closing;
            Assert(signer.LastProof!.All(x=>x==0));Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
        });
        await Case(async f=>{
            using var signer=new ProofKey();signer.AfterSign=()=>f.Clock.Seconds+=60;
            await using var h=f.Handshake(signer.Fingerprint);await Deny(()=>h.SignRecipientAsync(signer));
            Assert(signer.LastProof!.All(x=>x==0));
        });
        await Case(async f=>{
            using var signer=new ProofKey();await using var h=f.Handshake(signer.Fingerprint);
            f.Allowed=false;Deny(()=>h.GetRecipientRequestBytes());f.Allowed=true;
            await Deny(()=>h.SignRecipientAsync(signer));Assert(signer.Calls==0);
        });
        await Case(async f=>{
            if(!OperatingSystem.IsLinux())return;
            using var other=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var parentName=new byte[34];parentName[1]=11;
            var key=new LinuxNativeRecipientSigningKey("/tmp/unused-native-enrollment",Guid.NewGuid(),
                other.ExportSubjectPublicKeyInfo(),"/tmp/unused-parent",parentName,"/tmp/unused-parent-session",()=>"/tmp/unused-policy");
            await using var h=f.Handshake();await Deny(()=>h.SignRecipientAsync(key));
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
        });
        await Case(async f=>{
            await using var h=f.Handshake();
            var receipt=await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));
            var (payload,signature)=f.Activation(h.GetActivationRequestBytes(),receipt);
            await h.AcceptActivationAsync(payload,signature);
            await h.DisposeAsync();
            Assert(await h.LogoutLocallyAsync());
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
            Deny(()=>h.GetRecipientRequestBytes());
            await Deny(()=>h.LogoutLocallyAsync());
        });
        await Case(async f=>{
            await using var old=f.Handshake();
            var receipt=await old.AcceptDeliveryAsync(f.Envelope(old.GetRecipientRequestBytes()));
            var (payload,signature)=f.Activation(old.GetActivationRequestBytes(),receipt);
            await old.AcceptActivationAsync(payload,signature);await old.DisposeAsync();
            Assert(await f.Store.ClearIfActivationCurrentAsync(receipt.RequestDigest,
                Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(payload).Concat(signature).ToArray())),default));
            await using var replacement=f.Handshake();
            await replacement.AcceptDeliveryAsync(f.Envelope(replacement.GetRecipientRequestBytes()));
            Assert(!await old.LogoutLocallyAsync());
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Pending);
            Assert(await replacement.LogoutLocallyAsync());
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
        });
        await Case(async f=>{
            await using var h=f.Handshake();
            await h.AcceptDeliveryAsync(f.Envelope(h.GetRecipientRequestBytes()));
            Assert(await h.LogoutLocallyAsync());
            Deny(()=>h.GetActivationRequestBytes());
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
        });
        await Case(async f=>{
            using var signer=new ProofKey();
            var entered=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            signer.Hold=async()=>{entered.SetResult();await release.Task;};
            await using var h=f.Handshake(signer.Fingerprint);
            var signing=h.SignRecipientAsync(signer);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var logout=h.LogoutLocallyAsync();
            Assert(!logout.IsCompleted); // Cleanup waits for the hardware call to end.
            release.SetResult();
            await Deny(()=>signing);
            Assert(!await logout); // No session was delivered.
            Assert(signer.LastProof!.All(x=>x==0));
            Assert(f.Store.Inspect().Stage==NativeCredentialStage.Empty);
            Deny(()=>h.GetRecipientRequestBytes());
        });
        return checks;
    }
    internal static Task RunChannelLossDuringActivationAsync() => Case(async f=>{
        await using var handshake=f.Handshake();
        var receipt=await handshake.AcceptDeliveryAsync(f.Envelope(handshake.GetRecipientRequestBytes()));
        var (payload,signature)=f.Activation(handshake.GetActivationRequestBytes(),receipt);
        f.Protection.AfterProtect=()=>f.Allowed=false;
        try
        {
            await Deny(()=>handshake.AcceptActivationAsync(payload,signature));
            Assert(!f.Allowed);
        }
        finally
        {
            f.Protection.AfterProtect=null;
            f.Allowed=true;
        }
        Deny(()=>f.Store.Inspect());
        var reopened=DurableNativeSessionStore.OpenExisting(
            f.DirectoryPath,f.Protection,
            new(f.PublicKey,f.Audience,f.Subject["account_ref"],f.Subject["device_ref"],()=>f.Allowed),
            f.Clock);
        Assert(reopened.Inspect().Stage==NativeCredentialStage.Pending);
        await Deny(()=>handshake.AcceptActivationAsync(payload,signature));
    });

    private static async Task Case(Func<Fixture,Task> run){using var f=new Fixture();await run(f);}
    private static byte[] Canonical(SortedDictionary<string,object> value)=>JsonSerializer.SerializeToUtf8Bytes(value,new JsonSerializerOptions{Encoder=JavaScriptEncoder.UnsafeRelaxedJsonEscaping});
    // Friend-assembly-only software key. Production callers cannot derive this.
    private sealed class InvalidRecipientKey(int length) : NativeRecipientSigningKey
    {
        internal int PublicKeyCalls { get; private set; }
        internal int SignCalls { get; private set; }
        internal override byte[] PublicKey() { PublicKeyCalls++; return new byte[length]; }
        internal override Task<byte[]> SignAsync(byte[] message, CancellationToken ct)
        {
            SignCalls++;
            throw new InvalidOperationException("Signing callback must remain unused.");
        }
    }

    private sealed class ProofKey:NativeRecipientSigningKey,IDisposable
    {
        public readonly ECDsa Key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public int Calls;public Action? AfterSign;public Func<Task>? Hold;public byte[]? LastProof;
        public string Fingerprint=>Convert.ToHexStringLower(SHA256.HashData(PublicKey()));
        internal override byte[] PublicKey()=>Key.ExportSubjectPublicKeyInfo();
        internal override async Task<byte[]> SignAsync(byte[] message,CancellationToken ct)
        {
            Calls++;if(Hold is not null)await Hold();
            LastProof=Key.SignData(message,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            AfterSign?.Invoke();return LastProof;
        }
        public void Dispose()=>Key.Dispose();
    }
    private sealed class Fixture:IDisposable
    {
        public readonly string DirectoryPath=Path.Combine("/tmp","imortal-handshake-test-"+Guid.NewGuid().ToString("N"));
        public readonly string Audience="https://wallet.example",Commit=new('e',64);
        public readonly Clock Clock=new();public bool Allowed=true;
        public readonly TestProtection Protection=new();public readonly ECDsa Issuer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public readonly Dictionary<string,string> Subject=new(){{"account_ref",new('1',64)},{"device_ref",new('2',64)},{"session_ref",new('3',64)},{"grant_ref",new('4',64)}};
        public readonly byte[] Token=Enumerable.Range(1,32).Select(x=>(byte)x).ToArray();
        public byte[] PublicKey=>Issuer.ExportSubjectPublicKeyInfo();
        public readonly DurableNativeSessionStore Store;
        public Fixture(){if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException();Directory.CreateDirectory(DirectoryPath,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);Store=DurableNativeSessionStore.CreateForAuthorizedEnrollment(DirectoryPath,Protection,new(PublicKey,Audience,Subject["account_ref"],Subject["device_ref"],()=>Allowed),Clock);}
        public NativeSessionHandshake Handshake(string? fingerprint=null)=>new(Store,PublicKey,Audience,Subject,Commit,1,fingerprint??new string('f',64),Clock.Seconds+60,()=>Allowed,Clock);
        public byte[] Envelope(byte[] request)
        {
            using var doc=JsonDocument.Parse(request);using var receiver=ECDiffieHellman.Create();receiver.ImportSubjectPublicKeyInfo(Convert.FromBase64String(doc.RootElement.GetProperty("recipient_spki").GetString()!),out _);
            using var sender=ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);var hash=Convert.ToHexStringLower(SHA256.HashData(request));var text=Convert.ToBase64String(sender.ExportSubjectPublicKeyInfo());
            var shared=sender.DeriveRawSecretAgreement(receiver.PublicKey);var key=HKDF.DeriveKey(HashAlgorithmName.SHA256,shared,32,Convert.FromHexString(hash),Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-TOKEN:V1\0"));
            try{var nonce=RandomNumberGenerator.GetBytes(12);var cipher=new byte[48];var header=Canonical(new(StringComparer.Ordinal){{"protocol","imortal-native-session-envelope-v1"},{"request_digest",hash},{"sender_spki",text}});
                using(var aes=new AesGcm(key,16))aes.Encrypt(nonce,Token,cipher.AsSpan(0,32),cipher.AsSpan(32),header);
                return Canonical(new(StringComparer.Ordinal){{"protocol","imortal-native-session-envelope-v1"},{"request_digest",hash},{"sender_spki",text},{"nonce",Convert.ToBase64String(nonce)},{"ciphertext",Convert.ToBase64String(cipher)}});
            }finally{CryptographicOperations.ZeroMemory(shared);CryptographicOperations.ZeroMemory(key);}
        }
        public (byte[],byte[]) Activation(byte[] request,NativeSessionDeliveryReceipt receipt)
        {
            using var doc=JsonDocument.Parse(request);var payload=Canonical(new(StringComparer.Ordinal){
                {"protocol","imortal-native-session-activation-v1"},{"audience",Audience},{"subject",Subject},{"request_digest",receipt.RequestDigest},{"envelope_digest",receipt.EnvelopeDigest},
                {"delivery_commit_digest",new string('a',64)},{"session_commit_digest",Commit},{"session_revision",1},{"native_nonce",doc.RootElement.GetProperty("native_nonce").GetString()!},
                {"issued_at",Clock.Seconds},{"expires_at",Clock.Seconds+30},{"signer_fingerprint",Convert.ToHexStringLower(SHA256.HashData(PublicKey))},{"scope","account-session-only"}});
            return (payload,Issuer.SignData(Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }
        public void Dispose(){Issuer.Dispose();Protection.Dispose();CryptographicOperations.ZeroMemory(Token);Directory.Delete(DirectoryPath,true);}
    }
}
