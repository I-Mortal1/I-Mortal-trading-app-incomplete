using IMortal.NativeDeviceSession;
using System.Security.Cryptography;
using System.Text.Json;

static class NativeActivationChecks
{
    private sealed class InvalidSubjectLookup : Dictionary<string, string>, IReadOnlyDictionary<string, string>
    {
        bool IReadOnlyDictionary<string, string>.TryGetValue(string key, out string value)
        {
            value = "invalid-public-subject";
            return true;
        }
    }

    internal static int CheckIssuerSizePreflight()
    {
        var digest = new string('a', 64);
        var receipt = new NativeSessionDeliveryReceipt(digest, digest, "unused-public-fixture");
        var subject = new Dictionary<string, string>
        {
            ["account_ref"] = digest, ["device_ref"] = digest,
            ["session_ref"] = digest, ["grant_ref"] = digest,
        };
        var checks = 0;
        foreach (byte[]? key in new byte[]?[] { null, [], new byte[257] })
        {
            try
            {
                using var authority = new DeviceSessionAuthority(key!, "https://wallet.example", new TestClock());
                throw new Exception("Invalid device-session issuer accepted.");
            }
            catch (CryptographicException error) when (error.Message == "Pinned P256 issuer required.")
            {
                checks++;
            }
            var channelCalls = 0;
            try
            {
                using var activation = new NativeSessionActivation(key!, "https://wallet.example", subject,
                    receipt, digest, 1, () => { channelCalls++; return true; }, new TestClock(), digest);
                throw new Exception("Invalid activation issuer accepted.");
            }
            catch (CryptographicException error) when (error.Message == "Native activation unavailable.")
            {
                if (channelCalls != 0) throw new Exception("Invalid issuer reached the channel.");
                checks++;
            }
        }
        return checks;
    }

    public static async Task<int> Run()
    {
        using var fixture=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory,"native-session-activation.fixture.json")));
        var v=fixture.RootElement;var payload=Convert.FromBase64String(v.GetProperty("payload_b64").GetString()!);
        var signature=Convert.FromBase64String(v.GetProperty("signature_b64").GetString()!);
        var spki=Convert.FromBase64String(v.GetProperty("issuer_spki_b64").GetString()!);
        using var document=JsonDocument.Parse(payload);var p=document.RootElement;
        var context=p.GetProperty("subject").EnumerateObject().ToDictionary(x=>x.Name,x=>x.Value.GetString()!);
        var receipt=new NativeSessionDeliveryReceipt(p.GetProperty("request_digest").GetString()!,p.GetProperty("envelope_digest").GetString()!,"unused-public-fixture");
        var session=p.GetProperty("session_commit_digest").GetString()!;var checks=CheckIssuerSizePreflight();
        NativeSessionActivation New(TimeProvider? clock=null,Func<bool>? channel=null,string? nonce=null,byte[]? key=null,string? audience=null,string? commit=null,long revision=1)=>
            new(key??spki,audience??"https://wallet.example",context,receipt,commit??session,revision,channel??(()=>true),clock??new TestClock(),nonce??new string('2',64));
        Store Pending()=>new(receipt.RequestDigest,receipt.EnvelopeDigest);
        static async Task Reject(Func<Task> operation){try{await operation();}catch(CryptographicException){return;}throw new Exception("Unsafe native promotion accepted.");}
        {
            var subject = new InvalidSubjectLookup();
            foreach (var pair in context) subject.Add(pair.Key, pair.Value);
            var channelCalls = 0;
            try
            {
                using var native = new NativeSessionActivation(spki, "https://wallet.example", subject,
                    receipt, session, 1, () => { channelCalls++; return true; }, new TestClock(), new string('2', 64));
                throw new Exception("Invalid subject lookup accepted.");
            }
            catch (CryptographicException error) when (error.Message == "Native activation unavailable.")
            {
                if (channelCalls != 0) throw new Exception("Invalid subject reached the channel.");
                checks++;
            }
        }
        {
            using var native=New();var store=Pending();var activated=await native.AcceptAsync(payload,signature,store);
            if(store.Active!=activated.ActivationDigest||activated.AccountRef!=context["account_ref"]||activated.SessionRef!=context["session_ref"])throw new Exception("Python/.NET activation mismatch.");checks++;
            await Reject(()=>native.AcceptAsync(payload,signature,store));checks++;
            if(activated.ToString().Contains(activated.ActivationDigest))throw new Exception("Activation diagnostics not redacted.");checks++;
        }
        {
            using var native=New();var store=Pending();var altered=signature.ToArray();altered[0]^=1;
            await Reject(()=>native.AcceptAsync(payload,altered,store));if(store.Promotions!=0)throw new Exception();checks++;
        }
        {
            using var wrong=ECDsa.Create(ECCurve.NamedCurves.nistP256);using var native=New(key:wrong.ExportSubjectPublicKeyInfo());var store=Pending();
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Promotions!=0)throw new Exception();checks++;
        }
        foreach(var variant in new[]{"nonce","audience","commit","revision"})
        {
            using var native=New(nonce:variant=="nonce"?new string('3',64):null,audience:variant=="audience"?"https://other.example":null,
                commit:variant=="commit"?new string('4',64):null,revision:variant=="revision"?2:1);
            var store=Pending();await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Promotions!=0)throw new Exception();checks++;
        }
        {
            var clock=new TestClock();using var native=New(clock);var store=Pending();clock.Now+=30000;
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Promotions!=0)throw new Exception();checks++;
        }
        {
            var trusted=true;using var native=New(channel:()=>trusted);var store=Pending();trusted=false;
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Promotions!=0)throw new Exception();checks++;
        }
        {
            using var native=New();var store=Pending();store.PendingEnvelope=new string('5',64);
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Active is not null)throw new Exception();checks++;
        }
        {
            var trusted=true;using var native=New(channel:()=>trusted);var store=Pending();store.AfterPromotion=()=>trusted=false;
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Active is not null||store.Clears!=1)throw new Exception();checks++;
        }
        {
            using var native=New();var store=Pending();store.AfterPromotion=()=>native.Dispose();
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Active is not null||store.Clears!=1)throw new Exception();checks++;
        }
        {
            var trusted=true;using var native=New(channel:()=>trusted);var store=Pending();store.AfterPromotion=()=>{store.Active="newer-activation";trusted=false;};
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Active!="newer-activation")throw new Exception("Cleanup removed a newer activation.");checks++;
        }
        {
            var clock=new TestClock();using var native=New(clock);var store=Pending();store.AfterPromotion=()=>clock.Now+=30000;
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Active is not null||store.Clears!=1)throw new Exception();checks++;
        }
        {
            using var native=New();var store=Pending();using var cancel=new CancellationTokenSource();store.AfterPromotion=()=>cancel.Cancel();
            await Reject(()=>native.AcceptAsync(payload,signature,store,cancel.Token));if(store.Active is not null||store.Clears!=1)throw new Exception();checks++;
        }
        {
            var clock=new TestClock();var calls=0;
            bool Channel(){calls++;if(calls==3)clock.Now+=30000;return true;}
            using var native=New(clock,Channel);var store=Pending();
            await Reject(()=>native.AcceptAsync(payload,signature,store));if(store.Promotions!=0)throw new Exception("Expired assertion reached promotion after slow channel check.");checks++;
        }
        foreach(var change in new[]{"wall-rollback","tick-rollback","tick-expiry","frequency","channel","callback-expiry","clock-error"})
        {
            var clock=new SessionTimeTestClock();var allowed=true;var stall=false;
            using var native=New(clock,()=>{if(stall)clock.Ticks+=60*clock.Frequency;return allowed;});
            clock.Now+=1000;clock.Ticks+=10;native.GetRequestBytes();
            var wall=clock.Now;var tick=clock.Ticks;var frequency=clock.Frequency;
            if(change=="wall-rollback")clock.Now-=1000;
            if(change=="tick-rollback")clock.Ticks--;
            if(change=="tick-expiry")clock.Ticks+=60*clock.Frequency;
            if(change=="frequency")clock.Frequency++;
            if(change=="channel")allowed=false;
            if(change=="callback-expiry")stall=true;
            if(change=="clock-error")clock.Fail=true;
            void RejectRequest(){
                try{native.GetRequestBytes();}catch(CryptographicException error){
                    if(error.Message.Contains("PRIVATE_CLOCK_SENTINEL"))throw new Exception("Clock diagnostics escaped");return;
                }throw new Exception("Unsafe native session time context accepted: "+change);
            }
            RejectRequest();clock.Now=wall;clock.Ticks=tick;clock.Frequency=frequency;clock.Fail=false;allowed=true;stall=false;
            RejectRequest();checks++;
        }
        return checks;
    }
    private sealed class Store(string pendingRequest,string pendingEnvelope):IProtectedSessionActivationStore
    {
        public string PendingEnvelope=pendingEnvelope;public string? Active;public int Promotions,Clears;public Action? AfterPromotion;
        public Task<bool> StagePendingAsync(string request,string envelope,ReadOnlyMemory<byte> token,CancellationToken ct)=>Task.FromResult(false);
        public Task<bool> ClearIfCurrentAsync(string request,CancellationToken ct)=>Task.FromResult(false);
        public Task<bool> PromoteIfPendingAsync(string request,string envelope,string activation,ReadOnlyMemory<byte> payload,ReadOnlyMemory<byte> signature,CancellationToken ct)
        {
            Promotions++;
            if(request!=pendingRequest||envelope!=PendingEnvelope||Active is not null)return Task.FromResult(false);
            Active=activation;AfterPromotion?.Invoke();return Task.FromResult(true);
        }
        public Task<bool> ClearIfActivationCurrentAsync(string request,string activation,CancellationToken ct)
        {Clears++;if(request==pendingRequest&&Active==activation){Active=null;return Task.FromResult(true);}return Task.FromResult(false);}
    }
}
