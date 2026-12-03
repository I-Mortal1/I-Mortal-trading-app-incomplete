using IMortal.NativeDeviceSession;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

static class NativeDeliveryChecks
{
    public static async Task<int> Run()
    {
        using var vector=JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory,"native-session-envelope.fixture.json")));
        var root=vector.RootElement;var requestBytes=Convert.FromBase64String(root.GetProperty("request_b64").GetString()!);
        using var request=JsonDocument.Parse(requestBytes);var fields=request.RootElement;
        var wire=Convert.FromBase64String(root.GetProperty("envelope_b64").GetString()!);
        var expected=Convert.FromHexString(root.GetProperty("token_hex").GetString()!);var checks=0;
        NativeSessionRecipient New(TimeProvider clock,Func<bool>? channel=null)
        {
            // Public synthetic test scalar, matching Swift/Python; never an enrolled key.
            var scalar=new byte[32];scalar[31]=7;
            var key=ECDiffieHellman.Create(new ECParameters{Curve=ECCurve.NamedCurves.nistP256,D=scalar});
            CryptographicOperations.ZeroMemory(scalar);
            var subject=fields.GetProperty("subject").EnumerateObject().ToDictionary(x=>x.Name,x=>x.Value.GetString()!);
            return new(subject,fields.GetProperty("session_commit_digest").GetString()!,fields.GetProperty("device_fingerprint").GetString()!,
                fields.GetProperty("expires_at").GetInt64(),channel??(()=>true),clock,key,fields.GetProperty("recipient_nonce").GetString()!);
        }
        static async Task Reject(Func<Task> operation){try{await operation();}catch(CryptographicException){return;}throw new Exception("Unsafe delivery accepted.");}
        {
            using var recipient=New(new TestClock());using var store=new Store();
            if(!recipient.GetRequestBytes().SequenceEqual(requestBytes))throw new Exception("Python/.NET request mismatch.");checks++;
            if(!recipient.GetDeviceProofMessage().SequenceEqual(Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-RECIPIENT:V1\n").Concat(requestBytes)))throw new Exception();checks++;
            var receipt=await recipient.AcceptAsync(wire,store);
            if(store.Value is null||!store.Value.SequenceEqual(expected)||store.Borrowed.Span.ContainsAnyExcept((byte)0))throw new Exception("Token staging/cleanup failed.");checks++;
            var digest=Convert.ToHexStringLower(SHA256.HashData(wire));
            var ack=HMACSHA256.HashData(expected,Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-STORED:V1\n"+digest));
            if(receipt.EnvelopeDigest!=digest||!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(receipt.Acknowledgement),ack))throw new Exception("Acknowledgement mismatch.");checks++;
            await Reject(()=>recipient.AcceptAsync(wire,store));checks++;
            if(recipient.ToString().Contains(Convert.ToHexStringLower(expected))||receipt.ToString().Contains(receipt.Acknowledgement))throw new Exception("Diagnostic disclosure.");checks++;
        }
        {
            using var recipient=New(new TestClock());using var store=new Store();
            var changed=JsonSerializer.Deserialize<Dictionary<string,string>>(wire)!;
            var data=Convert.FromBase64String(changed["ciphertext"]);data[0]^=1;changed["ciphertext"]=Convert.ToBase64String(data);
            await Reject(()=>recipient.AcceptAsync(JsonSerializer.SerializeToUtf8Bytes(changed),store));
            if(store.Calls!=0)throw new Exception("Tampered token staged.");checks++;
        }
        {
            using var recipient=New(new TestClock());using var store=new Store();
            var changed=JsonSerializer.Deserialize<Dictionary<string,string>>(wire)!;changed["request_digest"]=new string('0',64);
            await Reject(()=>recipient.AcceptAsync(JsonSerializer.SerializeToUtf8Bytes(changed),store));if(store.Calls!=0)throw new Exception();checks++;
        }
        {
            using var recipient=New(new TestClock());using var store=new Store();
            var duplicate=Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(wire).Replace("{","{\"protocol\":\"duplicate\",",StringComparison.Ordinal));
            await Reject(()=>recipient.AcceptAsync(duplicate,store));if(store.Calls!=0)throw new Exception();checks++;
        }
        {
            var clock=new TestClock();using var recipient=New(clock);using var store=new Store();clock.Now+=60000;
            await Reject(()=>recipient.AcceptAsync(wire,store));if(store.Calls!=0)throw new Exception();checks++;
        }
        {
            var trusted=true;using var recipient=New(new TestClock(),()=>trusted);using var store=new Store();trusted=false;
            await Reject(()=>recipient.AcceptAsync(wire,store));if(store.Calls!=0)throw new Exception();checks++;
        }
        {
            var trusted=true;using var recipient=New(new TestClock(),()=>trusted);using var store=new Store{AfterStage=()=>trusted=false};
            await Reject(()=>recipient.AcceptAsync(wire,store));
            if(store.Clears!=1||store.Value is not null||store.Borrowed.Span.ContainsAnyExcept((byte)0))throw new Exception("Uncertain staging cleanup failed.");checks++;
        }
        {
            using var recipient=New(new TestClock());using var store=new Store{RejectStage=true};
            await Reject(()=>recipient.AcceptAsync(wire,store));if(store.Clears!=1||store.Value is not null)throw new Exception();checks++;
        }
        {
            using var recipient=New(new TestClock());using var store=new Store{AfterStage=()=>recipient.Dispose()};
            await Reject(()=>recipient.AcceptAsync(wire,store));
            if(store.Clears!=1||store.Value is not null)throw new Exception("Disposed receiver retained pending credential.");checks++;
        }
        {
            using var recipient=New(new TestClock());using var store=new Store();
            var changed=JsonSerializer.Deserialize<Dictionary<string,string>>(wire)!;changed["nonce"]+=" ";
            await Reject(()=>recipient.AcceptAsync(JsonSerializer.SerializeToUtf8Bytes(changed),store));if(store.Calls!=0)throw new Exception();checks++;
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
        {
            var clock=new SessionTimeTestClock();var window=new NativeSessionTimeWindow(clock);var armed=false;
            clock.FrequencyHook=()=>{
                if(!armed)return;armed=false;
                clock.Now+=1000;clock.Ticks+=10;window.Check(()=>true);clock.Now-=1000;clock.Ticks-=10;
            };
            var denied=false;try{window.Check(()=>{armed=true;return true;});}catch(CryptographicException){denied=true;}
            if(!denied)throw new Exception("Reentrant frequency callback lowered time observations");
            denied=false;try{window.Check(()=>true);}catch(CryptographicException){denied=true;}
            if(!denied)throw new Exception("Reentrant time failure resumed");checks++;
        }
        CryptographicOperations.ZeroMemory(expected);return checks;
    }
    private sealed class Store:IProtectedInitialSessionStore,IDisposable
    {
        public byte[]? Value;public ReadOnlyMemory<byte> Borrowed;public int Calls,Clears;public bool RejectStage;public Action? AfterStage;
        public Task<bool> StagePendingAsync(string requestDigest,string envelopeDigest,ReadOnlyMemory<byte> token,CancellationToken ct)
        {Calls++;Borrowed=token;if(!RejectStage)Value=token.ToArray();AfterStage?.Invoke();return Task.FromResult(!RejectStage);}
        public Task<bool> ClearIfCurrentAsync(string requestDigest,CancellationToken ct){Clears++;Dispose();return Task.FromResult(true);}
        public void Dispose(){if(Value is not null)CryptographicOperations.ZeroMemory(Value);Value=null;}
    }
}
