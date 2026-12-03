using IMortal.NativeDeviceSession;
using IMortal.NativeDeviceSession.Server;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;

static class ProtocolChecks
{
    public static async Task<int> Run()
    {
        var checks=0;
        async Task Case(Func<Fixture,NativeAccountSessionClient,Task> action){using var f=new Fixture();using var authority=new DeviceSessionAuthority(f.IssuerKey.ExportSubjectPublicKeyInfo(),"https://wallet.example",f.Clock);using var client=new NativeAccountSessionClient("https://wallet.example",authority,f.Store,new Handler(f),f.Clock);f.Authority=authority;await action(f,client);checks++;}
        static async Task Reject(Func<Task> operation){try{await operation();}catch(Exception e)when(e is CryptographicException or HttpRequestException or OperationCanceledException){return;}throw new Exception("Unsafe native login accepted");}
        await Case(async(f,client)=>{var session=await client.AuthenticateAsync("device-a","agent-a",f.Sign);if(f.Store.Value!.ToString().Contains(f.Credential))throw new Exception("Refresh credential exposed in diagnostics");if(session.AccountId!="account-a"||f.HardwareCalls!=1||f.Completions!=1||f.Store.Value?.RefreshToken!=f.Credential||f.Authority!.Current!=session)throw new Exception("Round trip failed");});
        await Case(async(f,client)=>{await client.AuthenticateAsync("device-a","agent-a",f.Sign);try{await f.Issuer.CompleteAsync(f.Credential,f.LastChallenge!,f.LastProof!);}catch(NativeSessionUnauthorizedException){return;}throw new Exception("Completion replay accepted");});
        await Case(async(f,client)=>{f.BadChallengeSignature=true;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.HardwareCalls!=0||f.Authority!.Current is not null)throw new Exception("Signed challenge bypass");});
        await Case(async(f,client)=>{f.Revoked=true;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.HardwareCalls!=0||f.Store.Value?.RefreshToken!=f.Credential)throw new Exception("Revoked hardware or rotated credential lost");});
        await Case(async(f,client)=>{f.Store.FailRotation=true;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.Store.Value is not null||f.HardwareCalls!=0)throw new Exception("Unpersisted token retained");});
        await Case(async(f,client)=>{f.LoseRefreshResponse=true;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.Store.Value is not null)throw new Exception("Ambiguous refresh credential retained");});
        await Case(async(f,client)=>{f.Store.CancelUnlock=true;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.Store.Value is null||f.Requests!=0)throw new Exception("Cancelled unlock removed credential or sent request");});
        await Case(async(f,client)=>{using var wrong=ECDsa.Create(ECCurve.NamedCurves.nistP256);await Reject(()=>client.AuthenticateAsync("device-a","agent-a",(request,_)=>Task.FromResult(wrong.SignData(request.GetMessage(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))));if(f.Completions!=0)throw new Exception("Wrong hardware proof submitted");});
        await Case(async(f,client)=>{await Reject(()=>client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>{var result=await f.Sign(request,ct);f.Clock.Now+=60001;return result;}));if(f.Completions!=0)throw new Exception("Expired proof submitted");});
        await Case(async(f,client)=>{f.LogoutDuringLeaseSignature=true;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.Authority!.Current is not null)throw new Exception("Logged-out account accepted");});
        await Case(async(f,client)=>{await Reject(()=>client.AuthenticateAsync("device-a","wrong-agent",f.Sign));if(f.HardwareCalls!=0)throw new Exception("Unregistered agent accepted");});
        await Case(async(f,client)=>{
            f.RegistrationId=Guid.Empty;
            await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));
            if(f.HardwareCalls!=0||f.Authority!.Current is not null)throw new Exception("Empty registration identity authorized signing");
        });
        foreach(var invalidKey in new byte[]?[]{null,[],new byte[257]})
        {
            using var f=new Fixture();f.RegistryKey=()=>invalidKey!;
            try {
                await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
                throw new Exception("Invalid registry key reached issuer");
            } catch(NativeSessionUnavailableException){if(f.Signs!=0)throw new Exception("Invalid registry key was signed");checks++;}
        }
        {
            using var f=new Fixture();f.RegistrationId=Guid.Empty;
            try {
                await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
                throw new Exception("Empty registry identity reached issuer");
            } catch(NativeSessionUnavailableException){if(f.Signs!=0)throw new Exception("Empty registry identity was signed");checks++;}
        }
        await Case(async(f,client)=>{f.HardwareVerified=false;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.HardwareCalls!=0)throw new Exception("Hardware flag bypass");});
        await Case(async(f,client)=>{await Reject(()=>client.AuthenticateAsync("wrong-device","agent-a",f.Sign));if(f.HardwareCalls!=0)throw new Exception("Device mismatch signed");});
        await Case(async(f,client)=>{await Reject(()=>client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>{var proof=await f.Sign(request,ct);f.Revoked=true;return proof;}));if(f.Authority!.Current is not null)throw new Exception("Revoked device received lease");});
        await Case(async(f,client)=>{await Reject(()=>client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>{var proof=await f.Sign(request,ct);f.LoginActive=false;return proof;}));if(f.Authority!.Current is not null)throw new Exception("Revoked account received lease");});
        await Case(async(f,client)=>{f.Store.Value=new("account-a","PRIVATE_INVALID_SENTINEL");await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.Requests!=0||f.HardwareCalls!=0)throw new Exception("Invalid credential transmitted");});
        await Case(async(f,client)=>{f.Store.Value=new("",new string('A',64));await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.Requests!=0)throw new Exception("Invalid account credential transmitted");});
        await Case(async(f,client)=>{using var cancellation=new CancellationTokenSource();await Reject(()=>client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>{var proof=await f.Sign(request,ct);cancellation.Cancel();return proof;},cancellation.Token));if(f.Completions!=0||f.Authority!.Current is not null||f.Store.Value?.RefreshToken!=f.Credential)throw new Exception("Cancelled hardware prompt activated session or discarded persisted rotation");});
        await Case(async(f,client)=>{
            f.Store.AfterReplace=()=>f.Clock.Now+=3600001;
            await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));
            if(f.Requests!=1||f.HardwareCalls!=0||f.Authority!.Current is not null||f.Store.Value?.RefreshToken!=f.Credential)
                throw new Exception("Expired persisted refresh continued login or lost rotation");
        });
        await Case(async(f,client)=>{
            using var cancel=new CancellationTokenSource();f.Store.AfterReplace=cancel.Cancel;
            await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign,cancel.Token));
            if(f.Requests!=1||f.HardwareCalls!=0||f.Authority!.Current is not null||f.Store.Value?.RefreshToken!=f.Credential)
                throw new Exception("Cancelled persisted refresh continued login or lost rotation");
        });
        await Case(async(f,client)=>{f.Store.ConcurrentRotation=true;await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));if(f.Store.Value?.RefreshToken!=new string('B',64)||f.HardwareCalls!=0||f.Authority!.Current is not null)throw new Exception("Failed refresh deleted concurrent replacement or authorized login");});
        {
            var store=new Store();var old=store.Value!;var newer=new NativeRefreshCredential("account-a",new string('C',64));
            if(!await store.ReplaceAsync(old,newer,default)||await store.ClearIfCurrentAsync(old,default)||store.Value!=newer)throw new Exception("Compare-and-delete lost concurrent credential");
            if(!await store.ClearIfCurrentAsync(newer,default)||store.Value is not null)throw new Exception("Current uncertain credential retained");
            checks++;
        }
        using(var signerKey=ECDsa.Create(ECCurve.NamedCurves.nistP256)){
            var signer=new ProvisionedNativeSessionSigner(signerKey);var message=System.Text.Encoding.UTF8.GetBytes(DeviceSessionAuthority.Domain+"{}");var signature=await signer.SignAsync(message,default);
            if(!signerKey.VerifyData(message,signature,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new Exception("Provisioned signer failed");checks++;
            try{await signer.SignAsync(System.Text.Encoding.UTF8.GetBytes("UNRELATED-DOMAIN\n{}"),default);throw new Exception("Arbitrary server signature allowed");}catch(CryptographicException){checks++;}
        }
        using(var bounded=new Fixture()){
            for(var index=0;index<3;index++)await bounded.Issuer.ChallengeAsync(bounded.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
            try{await bounded.Issuer.ChallengeAsync(bounded.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));throw new Exception("Pending request budget exceeded");}catch(NativeSessionUnavailableException){if(bounded.Signs!=3)throw new Exception("Signing happened before budget check");checks++;}
        }
        foreach(var failure in new[]{"signer-rejected","cancelled"})
        {
            using var f=new Fixture();
            for(var attempt=0;attempt<4;attempt++)
            {
                using var cancel=new CancellationTokenSource();
                f.MutateSignedMessage=failure=="signer-rejected";
                f.AfterSign=failure=="cancelled"?cancel.Cancel:null;
                var denied=false;
                try {await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)),cancel.Token);}
                catch(Exception e)when(e is NativeSessionUnavailableException or OperationCanceledException){denied=true;}
                if(!denied||f.Signs!=attempt+1)throw new Exception("Failed challenge retained capacity");
            }
            f.MutateSignedMessage=false;f.AfterSign=null;
            await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
            if(f.Signs!=5)throw new Exception("Cleanup did not restore challenge capacity");checks++;
        }
        {
            using var f=new Fixture();
            for(var index=0;index<3;index++)await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
            f.Clock.Now+=60001;
            await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
            if(f.Signs!=4)throw new Exception("Expired challenge capacity not reclaimed");checks++;
        }
        {
            using var f=new Fixture();string? first=null;
            for(var index=0;index<3;index++){
                var challenge=await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
                using var payload=JsonDocument.Parse(Convert.FromBase64String(challenge.PayloadBase64));
                first??=payload.RootElement.GetProperty("challengeId").GetString();
            }
            var denied=false;
            try{await f.Issuer.CompleteAsync(f.Credential,first!,new byte[64]);}
            catch(NativeSessionUnauthorizedException){denied=true;}
            if(!denied)throw new Exception("Invalid completion accepted");
            await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
            if(f.Signs!=4)throw new Exception("Consumed completion retained capacity");checks++;
        }
        using(var unavailable=new Fixture()){
            var issuer=new NativeDeviceSessionIssuer(_=>new("account-a",DateTimeOffset.FromUnixTimeMilliseconds(unavailable.Clock.Now+60000)),new UnavailableRegisteredNativeDevices(),new UnavailableNativeSessionIssuerSigner(),"https://wallet.example",unavailable.Clock);
            try{await issuer.ChallengeAsync(unavailable.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));throw new Exception("Unavailable issuer signed");}catch(NativeSessionUnavailableException){checks++;}
        }
        foreach(var stage in new[]{"registry-start","challenge-sign","registry-challenge-final","lease-sign","registry-final"}){
            using var f=new Fixture();using var cancellation=new CancellationTokenSource();
            f.AfterFind=()=>{if((stage=="registry-start"&&f.Finds==1)||(stage=="registry-challenge-final"&&f.Finds==2)||(stage=="registry-final"&&f.Finds==4))cancellation.Cancel();};
            f.AfterSign=()=>{if((stage=="challenge-sign"&&f.Signs==1)||(stage=="lease-sign"&&f.Signs==2))cancellation.Cancel();};
            try{
                var challenge=await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)),cancellation.Token);
                var payload=Convert.FromBase64String(challenge.PayloadBase64);
                using var document=JsonDocument.Parse(payload);
                var proof=f.DeviceKey.SignData(System.Text.Encoding.UTF8.GetBytes(NativeDeviceSessionIssuer.RequestDomain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                await f.Issuer.CompleteAsync(f.Credential,document.RootElement.GetProperty("challengeId").GetString()!,proof,cancellation.Token);
                throw new Exception("Cancelled issuer operation returned signed authorization: "+stage);
            }catch(OperationCanceledException){checks++;}
        }
        foreach(var stage in new[]{"challenge-sign","registry-challenge-final","registry-completion","lease-sign","registry-final"}){
            using var f=new Fixture();
            f.AfterSign=()=>{if((stage=="challenge-sign"&&f.Signs==1)||(stage=="lease-sign"&&f.Signs==2))f.LoginExpiry=f.Clock.Now+1000;};
            f.AfterFind=()=>{if((stage=="registry-challenge-final"&&f.Finds==2)||(stage=="registry-completion"&&f.Finds==3)||(stage=="registry-final"&&f.Finds==4))f.LoginExpiry=f.Clock.Now+1000;};
            try{
                var challenge=await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
                var payload=Convert.FromBase64String(challenge.PayloadBase64);
                using var document=JsonDocument.Parse(payload);
                var proof=f.DeviceKey.SignData(System.Text.Encoding.UTF8.GetBytes(NativeDeviceSessionIssuer.RequestDomain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                await f.Issuer.CompleteAsync(f.Credential,document.RootElement.GetProperty("challengeId").GetString()!,proof);
                throw new Exception("Signed native authorization outlived shortened login: "+stage);
            }catch(NativeSessionUnauthorizedException){checks++;}
        }
        await Case(async(f,client)=>{
            f.LoginExpiry=f.Clock.Now+5000;
            await client.AuthenticateAsync("device-a","agent-a",f.Sign);
            if(f.Authority!.Current is null)throw new Exception("Valid short-lived login rejected");
        });
        foreach(var change in new[]{"unavailable","replace-key"})
        foreach(var stage in new[]{"registry-start","challenge-sign","registry-challenge-final","registry-completion","registry-final"}){
            using var f=new Fixture();using var other=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            void Change(){if(change=="unavailable")f.SignerAvailable=false;else f.AlternateIssuerKey=other;}
            f.AfterFind=()=>{if((stage=="registry-start"&&f.Finds==1)||(stage=="registry-challenge-final"&&f.Finds==2)||(stage=="registry-completion"&&f.Finds==3)||(stage=="registry-final"&&f.Finds==4))Change();};
            f.AfterSign=()=>{if(stage=="challenge-sign"&&f.Signs==1)Change();};
            try{
                var challenge=await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
                if(stage is "registry-start" or "challenge-sign" or "registry-challenge-final")throw new Exception("Changed issuer returned challenge: "+change+" during "+stage);
                var payload=Convert.FromBase64String(challenge.PayloadBase64);using var document=JsonDocument.Parse(payload);
                var proof=f.DeviceKey.SignData(System.Text.Encoding.UTF8.GetBytes(NativeDeviceSessionIssuer.RequestDomain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                await f.Issuer.CompleteAsync(f.Credential,document.RootElement.GetProperty("challengeId").GetString()!,proof);
                throw new Exception("Changed issuer accepted: "+change+" during "+stage);
            }catch(NativeSessionUnavailableException){checks++;}
        }
        using(var f=new Fixture()){
            f.MutateSignedMessage=true;
            try{await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));throw new Exception("Provider-mutated signing message accepted");}
            catch(NativeSessionUnavailableException){checks++;}
        }
        foreach(var change in new[]{"revoked","unverified","owner-removed","registration-replaced","key-replaced"}){
            using var f=new Fixture();using var other=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            f.AfterSign=()=>{
                if(change=="revoked")f.Revoked=true;
                else if(change=="unverified")f.HardwareVerified=false;
                else if(change=="owner-removed")f.WalletOwner=false;
                else if(change=="registration-replaced")f.RegistrationId=Guid.NewGuid();
                else f.RegisteredSpkiOverride=other.ExportSubjectPublicKeyInfo();
            };
            try{await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));throw new Exception("Changed device received signed challenge: "+change);}
            catch(Exception error)when(error is NativeSessionUnavailableException or NativeSessionUnauthorizedException){checks++;}
        }
        foreach(var stage in new[]{"challenge-sign","challenge-final","before-completion","lease-final"}){
            using var f=new Fixture();
            f.AfterSign=()=>{if(stage=="challenge-sign"&&f.Signs==1)f.Clock.Now-=1000;};
            f.AfterFind=()=>{if((stage=="challenge-final"&&f.Finds==2)||(stage=="lease-final"&&f.Finds==4))f.Clock.Now-=1000;};
            try{
                var challenge=await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
                if(stage is "challenge-sign" or "challenge-final")throw new Exception("Clock rollback returned signed challenge: "+stage);
                var payload=Convert.FromBase64String(challenge.PayloadBase64);using var document=JsonDocument.Parse(payload);
                var proof=f.DeviceKey.SignData(System.Text.Encoding.UTF8.GetBytes(NativeDeviceSessionIssuer.RequestDomain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                if(stage=="before-completion")f.Clock.Now-=1000;
                await f.Issuer.CompleteAsync(f.Credential,document.RootElement.GetProperty("challengeId").GetString()!,proof);
                throw new Exception("Clock rollback returned signed lease: "+stage);
            }catch(NativeSessionUnavailableException){checks++;}
        }
        foreach(var nonce in new[]{new string('A',43)+"\n",new string('A',43)+"\r\n",new string('A',42),new string('A',44)}){
            using var f=new Fixture();
            try{await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",nonce);throw new Exception("Malformed nonce accepted");}
            catch(ArgumentException){if(f.Finds!=0||f.Signs!=0)throw new Exception("Malformed nonce reached provider");checks++;}
        }
        foreach(var field in new[]{"device","agent"}){
            using var f=new Fixture();
            try{await f.Issuer.ChallengeAsync(f.Credential,field=="device"?"device-a\n":"device-a",field=="agent"?"agent-a\n":"agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));throw new Exception("Newline identity accepted");}
            catch(ArgumentException){if(f.Finds!=0||f.Signs!=0)throw new Exception("Malformed identity reached provider");checks++;}
        }
        using(var f=new Fixture()){
            var challenge=await f.Issuer.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));
            var payload=Convert.FromBase64String(challenge.PayloadBase64);using var document=JsonDocument.Parse(payload);
            var id=document.RootElement.GetProperty("challengeId").GetString()!;
            var proof=f.DeviceKey.SignData(System.Text.Encoding.UTF8.GetBytes(NativeDeviceSessionIssuer.RequestDomain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            try{await f.Issuer.CompleteAsync(f.Credential,id,null!);throw new Exception("Null proof accepted");}
            catch(NativeSessionUnauthorizedException){checks++;}
            try{await f.Issuer.CompleteAsync(f.Credential,id,proof);throw new Exception("Failed proof replay accepted");}
            catch(NativeSessionUnauthorizedException){checks++;}
        }
        foreach(var id in new string?[]{null,new string('A',43)+"\n",new string('A',42)}){
            using var f=new Fixture();
            try{await f.Issuer.CompleteAsync(f.Credential,id!,new byte[64]);throw new Exception("Malformed challenge identifier accepted");}
            catch(NativeSessionUnauthorizedException){if(f.Finds!=0||f.Signs!=0)throw new Exception("Malformed completion reached provider");checks++;}
        }
        using(var f=new Fixture()){
            f.SignerAvailable=false;
            var disabled=new NativeDeviceSessionIssuer(_=>new("account-a",DateTimeOffset.FromUnixTimeMilliseconds(f.Clock.Now+60000)),f,f,"https://wallet.example",f.Clock);
            f.SignerAvailable=true;
            try{await disabled.ChallengeAsync(f.Credential,"device-a","agent-a",DeviceSessionAuthority.Base64Url(RandomNumberGenerator.GetBytes(32)));throw new Exception("Initially unavailable issuer self-activated");}
            catch(NativeSessionUnavailableException){checks++;}
        }
        await Case(async(f,client)=>{
            f.AfterSign=()=>f.LoginExpiry=f.Clock.Now+120000;
            await client.AuthenticateAsync("device-a","agent-a",f.Sign);
            if(f.Authority!.Current is null)throw new Exception("Login expiry still covering lease was rejected");
        });
        await Case(async(f,client)=>{
            byte[]? proof=null;
            await client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>proof=await f.Sign(request,ct));
            if(proof is null||proof.Any(x=>x!=0))throw new Exception("Successful hardware proof buffer retained");
        });
        await Case(async(f,client)=>{
            byte[]? proof=null;
            await Reject(()=>client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>{
                proof=await f.Sign(request,ct);client.Dispose();return proof;
            }));
            if(proof is null||proof.Any(x=>x!=0)||f.Completions!=0||f.Authority!.Current is not null)
                throw new Exception("Disposed client released proof or activated session");
            var requests=f.Requests;
            await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));
            if(f.Requests!=requests)throw new Exception("Disposed client transmitted another request");
            client.Dispose();
        });
        await Case(async(f,client)=>{
            var entered=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            byte[]? proof=null;
            var active=client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>{
                entered.SetResult();await release.Task;proof=await f.Sign(request,ct);return proof;
            });
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var queued=client.AuthenticateAsync("device-a","agent-a",f.Sign);
            client.Dispose();
            await Reject(()=>queued);release.SetResult();await Reject(()=>active);
            if(proof is null||proof.Any(x=>x!=0)||f.Completions!=0||f.HardwareCalls!=1||f.Authority!.Current is not null)
                throw new Exception("Client shutdown raced hardware/queued login");
            if(f.Store.Value?.RefreshToken!=f.Credential)throw new Exception("Shutdown discarded durable rotation");
        });
        await Case(async(f,client)=>{
            byte[]? proof=null;
            using var wrong=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            await Reject(()=>client.AuthenticateAsync("device-a","agent-a",(request,ct)=>{
                proof=wrong.SignData(request.GetMessage(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                return Task.FromResult(proof);
            }));
            if(proof is null||proof.Any(x=>x!=0)||f.Completions!=0)throw new Exception("Rejected proof not cleared");
        });
        await Case(async(f,client)=>{
            var entered=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            byte[]? borrowedProof=null;
            var first=client.AuthenticateAsync("device-a","agent-a",async(request,ct)=>{
                entered.SetResult();await release.Task;borrowedProof=await f.Sign(request,ct);return borrowedProof;
            });
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var requests=f.Requests;var currentCredential=f.Store.Value;
            try
            {
                var duplicate=client.AuthenticateAsync("device-a","agent-a",f.Sign);
                await Reject(()=>duplicate.WaitAsync(TimeSpan.FromSeconds(2)));
                if(f.Requests!=requests||f.Store.Value!=currentCredential||f.Completions!=0)
                    throw new Exception("Duplicate authentication changed pending rotation");
            }
            finally { release.TrySetResult(); }
            var active=await first.WaitAsync(TimeSpan.FromSeconds(5));
            if(f.Authority!.Current!=active||f.HardwareCalls!=1||f.Completions!=1||f.Store.Value!=currentCredential)
                throw new Exception("Rejected duplicate invalidated original login");
            if(borrowedProof is null||borrowedProof.Any(x=>x!=0))throw new Exception("Completed proof retained");
        });
        await Case(async(f,client)=>{
            f.RewriteReply=(path,json)=>path.EndsWith("/refresh")?json[..^1]+",\"displayName\":\"Fixture user\"}":json;
            await client.AuthenticateAsync("device-a","agent-a",f.Sign);
            if(f.Authority!.Current is null)throw new Exception("Existing optional display name broke native login");
        });
        foreach(var stage in new[]{"refresh","challenge","complete"})
        foreach(var variant in new[]{"duplicate","case-alias","unknown","missing","null","array"})
        await Case(async(f,client)=>{
            f.RewriteReply=(path,json)=>{
                if(!path.EndsWith("/"+stage))return json;
                using var document=JsonDocument.Parse(json);var first=document.RootElement.EnumerateObject().First();
                var rest=string.Join(",",document.RootElement.EnumerateObject().Skip(1).Select(x=>x.ToString()));
                return variant switch{
                    "duplicate"=>json[..^1]+","+JsonSerializer.Serialize(first.Name)+":"+first.Value.GetRawText()+"}",
                    "case-alias"=>json[..^1]+","+JsonSerializer.Serialize(first.Name.ToUpperInvariant())+":"+first.Value.GetRawText()+"}",
                    "unknown"=>json[..^1]+",\"unrequestedAuthority\":true}",
                    "missing"=>"{"+rest+"}",
                    "null"=>"{"+JsonSerializer.Serialize(first.Name)+":null,"+rest+"}",
                    _=>"[]"};
            };
            await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign));
            if(f.Authority!.Current is not null)throw new Exception("Ambiguous reply activated a native session");
            if(stage!="complete"&&f.HardwareCalls!=0)throw new Exception("Malformed pre-proof reply reached hardware");
            if(stage=="refresh"&&f.Store.Value is not null)throw new Exception("Uncertain refresh retained stale credential");
            if(stage!="refresh"&&f.Store.Value?.RefreshToken!=f.Credential)throw new Exception("Malformed signed envelope discarded durable rotation");
        });
        {
            using var f=new Fixture();var proxy=new ProxyProbe();var previous=HttpClient.DefaultProxy;
            var listener=new System.Net.Sockets.TcpListener(IPAddress.Loopback,0);listener.Start();
            using var cancellation=new CancellationTokenSource(TimeSpan.FromSeconds(5));
            async Task CloseAcceptedPeer(){using var peer=await listener.AcceptTcpClientAsync(cancellation.Token);}
            var direct=CloseAcceptedPeer();
            try{
                HttpClient.DefaultProxy=proxy;
                var origin="https://127.0.0.1:"+((IPEndPoint)listener.LocalEndpoint).Port;
                using var authority=new DeviceSessionAuthority(f.IssuerKey.ExportSubjectPublicKeyInfo(),origin,f.Clock);
                using var client=new NativeAccountSessionClient(origin,authority,f.Store,NativeAccountSessionClient.CreateSoftwareTestHandler(),f.Clock);
                await Reject(()=>client.AuthenticateAsync("device-a","agent-a",f.Sign,cancellation.Token));
                if(proxy.Calls!=0)throw new Exception("Protected account transport consulted ambient proxy");
                await direct;
                if(f.HardwareCalls!=0||authority.Current is not null)throw new Exception("Failed TLS reached hardware or activated account");
                checks++;
            }finally{
                cancellation.Cancel();listener.Stop();HttpClient.DefaultProxy=previous;
                try{await direct;}catch(Exception e)when(e is OperationCanceledException or System.Net.Sockets.SocketException or ObjectDisposedException){}
            }
        }
        {
            using var f=new Fixture();using var authority=new DeviceSessionAuthority(f.IssuerKey.ExportSubjectPublicKeyInfo(),"https://wallet.example",f.Clock);
            var previous=f.Store.Value;var denied=false;
            try{using var client=new NativeAccountSessionClient("https://wallet.example",authority,f.Store,f.Clock);}
            catch(CryptographicException){denied=true;}
            if(!denied||f.Store.Unlocks!=0||f.Requests!=0||f.HardwareCalls!=0||f.Store.Value!=previous)
                throw new Exception("Unenrolled public account channel accessed credentials or authority");
            checks++;
        }
        return checks;
    }
    // Operator-only tripwire; no proxy server, external endpoint or real credentials.
    private sealed class ProxyProbe:IWebProxy
    {
        public int Calls;public ICredentials? Credentials{get;set;}
        public Uri GetProxy(Uri destination){Interlocked.Increment(ref Calls);throw new InvalidOperationException("Ambient proxy selected");}
        public bool IsBypassed(Uri host){Interlocked.Increment(ref Calls);return false;}
    }
    private sealed class Store:INativeRefreshCredentialStore
    {
        public NativeRefreshCredential? Value=new("account-a",new string('A',64));public int Unlocks;public bool FailRotation,CancelUnlock,ConcurrentRotation;public Action? AfterReplace;
        public Task<NativeRefreshCredential?> UnlockAsync(CancellationToken ct){Unlocks++;if(CancelUnlock)throw new OperationCanceledException();return Task.FromResult(Value);}
        public Task<bool> ReplaceAsync(NativeRefreshCredential expected,NativeRefreshCredential replacement,CancellationToken ct){if(ConcurrentRotation){Value=new("account-a",new string('B',64));return Task.FromResult(false);}if(FailRotation||Value!=expected)return Task.FromResult(false);Value=replacement;AfterReplace?.Invoke();return Task.FromResult(true);}
        public Task<bool> ClearIfCurrentAsync(NativeRefreshCredential expected,CancellationToken ct){if(Value!=expected)return Task.FromResult(false);Value=null;return Task.FromResult(true);}
    }
    private sealed class Fixture:IDisposable,IRegisteredNativeDevices,INativeSessionIssuerSigner
    {
        public readonly ECDsa IssuerKey=ECDsa.Create(ECCurve.NamedCurves.nistP256),DeviceKey=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public Func<string,string,string>? RewriteReply;public readonly TestClock Clock=new();public readonly Store Store=new();public NativeDeviceSessionIssuer Issuer;
        public DeviceSessionAuthority? Authority;public string Credential=new('A',64);public bool LoginActive=true,Revoked,BadChallengeSignature,LoseRefreshResponse,LogoutDuringLeaseSignature;public bool HardwareVerified=true;
        public int Requests,HardwareCalls,Completions,Signs,Finds;public string? LastChallenge;public byte[]? LastProof;public Action? AfterSign,AfterFind;public long? LoginExpiry;public bool SignerAvailable=true,MutateSignedMessage,WalletOwner=true;public ECDsa? AlternateIssuerKey;public Guid RegistrationId=Guid.Parse("11111111-1111-4111-8111-111111111111");public byte[]? RegisteredSpkiOverride;public Func<byte[]>? RegistryKey;
        public Fixture(){Issuer=new NativeDeviceSessionIssuer(token=>token==Credential&&LoginActive?new("account-a",DateTimeOffset.FromUnixTimeMilliseconds(LoginExpiry??Clock.Now+3600000)):null,this,this,"https://wallet.example",Clock);}
        public bool IsAvailable=>SignerAvailable;public byte[] PublicKeySpki=>(AlternateIssuerKey??IssuerKey).ExportSubjectPublicKeyInfo();
        public Task<byte[]> SignAsync(byte[] message,CancellationToken ct){Signs++;if(MutateSignedMessage)message[^1]^=1;var signature=(AlternateIssuerKey??IssuerKey).SignData(message,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);if(LogoutDuringLeaseSignature&&Signs==2)LoginActive=false;AfterSign?.Invoke();return Task.FromResult(signature);}
        public Task<RegisteredNativeDevice?> FindActiveAsync(string account,string device,string agent,CancellationToken ct){Finds++;AfterFind?.Invoke();return Task.FromResult<RegisteredNativeDevice?>(account=="account-a"&&device=="device-a"&&agent=="agent-a"?new(account,device,RegistrationId,RegistryKey is null?(RegisteredSpkiOverride??DeviceKey.ExportSubjectPublicKeyInfo()):RegistryKey(),HardwareVerified,WalletOwner,Revoked):null);}
        public Task<byte[]> Sign(VerifiedDeviceSessionRequest request,CancellationToken ct){HardwareCalls++;return Task.FromResult(DeviceKey.SignData(request.GetMessage(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation));}
        public async Task<HttpResponseMessage> Handle(HttpRequestMessage request,CancellationToken ct)
        {
            Requests++;using var body=JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));var root=body.RootElement;
            if(request.RequestUri!.AbsolutePath=="/auth/refresh"){
                if(root.GetProperty("refreshToken").GetString()!=Credential)return new(HttpStatusCode.Unauthorized);
                Credential=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));if(LoseRefreshResponse)throw new HttpRequestException("Fixture response lost");
                return Reply(new{AccountId="account-a",RefreshToken=Credential,ExpiresAt=DateTimeOffset.FromUnixTimeMilliseconds(Clock.Now+3600000)},request.RequestUri.AbsolutePath);
            }
            var token=request.Headers.Authorization?.Parameter??"";
            try{
                if(request.RequestUri.AbsolutePath.EndsWith("/challenge")){
                    var response=await Issuer.ChallengeAsync(token,root.GetProperty("deviceId").GetString()!,root.GetProperty("agentId").GetString()!,root.GetProperty("nativeNonce").GetString()!,ct);
                    if(BadChallengeSignature)response=response with{SignatureBase64=Convert.ToBase64String(new byte[64])};return Reply(response,request.RequestUri.AbsolutePath);
                }
                Completions++;LastChallenge=root.GetProperty("challengeId").GetString();LastProof=Convert.FromBase64String(root.GetProperty("signatureBase64").GetString()!);
                return Reply(await Issuer.CompleteAsync(token,LastChallenge!,LastProof,ct),request.RequestUri.AbsolutePath);
            }catch(NativeSessionUnavailableException){return new(HttpStatusCode.ServiceUnavailable);}catch(NativeSessionUnauthorizedException){return new(HttpStatusCode.Unauthorized);}
        }
        private HttpResponseMessage Reply(object value,string path){
            var json=JsonSerializer.Serialize(value,new JsonSerializerOptions{PropertyNamingPolicy=JsonNamingPolicy.CamelCase});
            return new(HttpStatusCode.OK){Content=new StringContent(RewriteReply?.Invoke(path,json)??json,System.Text.Encoding.UTF8,"application/json")};
        }
        public void Dispose(){IssuerKey.Dispose();DeviceKey.Dispose();}
    }
    private sealed class Handler(Fixture fixture):HttpMessageHandler{protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)=>fixture.Handle(request,ct);}
}
