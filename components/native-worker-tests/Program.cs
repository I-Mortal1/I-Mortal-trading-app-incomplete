using IMortal.WindowsDeviceHost;
using System.Text.Json;

// I_Mortal accepted isolation is unavailable: no subprocess or signer may run.
var checks=0;
void Assert(bool ok){if(!ok)throw new Exception("Native worker invariant failed.");checks++;}
async Task Deny(Func<Task> call)
{
    try{await call();}catch(Exception error) when(error is InvalidOperationException or OperationCanceledException)
    {Assert(!error.ToString().Contains("private test diagnostic"));return;}
    throw new Exception("Unsafe native worker request accepted.");
}
string Message()=>JsonSerializer.Serialize(new{channel="imortal.trading.v1",id=Guid.NewGuid().ToString("D"),method="synthetic-only"});
foreach(var executable in new string?[]{null,"/nonexistent/I_Mortal-public-worker","C:\\nonexistent\\I_Mortal-public-worker.exe"})
{
    var attempts=0;
    using var worker=new NativeWorker(new("https://wallet.example",executable,[]),
        (_,_)=>{attempts++;return Task.FromResult(Array.Empty<byte>());});
    await Deny(()=>worker.Request(Message(),"https://wallet.example"));Assert(attempts==0);
    await Deny(()=>worker.Request(Message(),"https://wallet.example"));Assert(attempts==0);
}
{
    var attempts=0;
    using var worker=new NativeWorker(new("https://wallet.example"),(_,_)=>{attempts++;return Task.FromResult(Array.Empty<byte>());});
    using var cancel=new CancellationTokenSource();cancel.Cancel();
    await Deny(()=>worker.Request(Message(),"https://wallet.example",cancel.Token));Assert(attempts==0);
}
    foreach(var field in new[]{"privateKey","encrypted_private_key","API-key","api_secret","password","accessToken","refresh_token","mnemonic","seed","credentials"})
    {
        using var secret=JsonDocument.Parse(JsonSerializer.Serialize(new{rows=new[]{new Dictionary<string,string>{{field,"SYNTHETIC_SECRET_CANARY"}}}}));
        await Deny(()=>{NativeReplyPolicy.RequirePublic(secret.RootElement);return Task.CompletedTask;});
    }
    foreach(var header in new[]{"PRIVATE KEY","ENCRYPTED PRIVATE KEY","OPENSSH PRIVATE KEY","PGP PRIVATE KEY BLOCK"})
    {
        using var secret=JsonDocument.Parse(JsonSerializer.Serialize(new{message="-----BEGIN "+header+"-----"}));
        await Deny(()=>{NativeReplyPolicy.RequirePublic(secret.RootElement);return Task.CompletedTask;});
    }
    using(var publicData=JsonDocument.Parse("""{"publicKey":"public","keyFingerprint":"fingerprint","signature":"signature","credentialRef":"ref","private_key_export_allowed":false}"""))
    {NativeReplyPolicy.RequirePublic(publicData.RootElement);Assert(true);}
    using(var oversized=JsonDocument.Parse(JsonSerializer.Serialize(new {a=new string('x',150000),b=new string('x',150000)})))
        await Deny(()=>{NativeReplyPolicy.RequirePublic(oversized.RootElement);return Task.CompletedTask;});
    foreach(var raw in new[]{new string('[',34)+"0"+new string(']',34), "["+string.Join(",",Enumerable.Repeat("null",20001))+"]", "1e999"})
    {
        using var invalid=JsonDocument.Parse(raw);
        await Deny(()=>{NativeReplyPolicy.RequirePublic(invalid.RootElement);return Task.CompletedTask;});
    }
    using(var vectors=JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory,"native-reply-field-vectors.json"))))
    {
        foreach(var field in vectors.RootElement.GetProperty("forbiddenFields").EnumerateArray())
        {
            using var data=JsonDocument.Parse(JsonSerializer.Serialize(new Dictionary<string,object>{{"nested",new Dictionary<string,string>{{field.GetString()!,"SYNTHETIC_PRIVATE_CANARY"}}}}));
            await Deny(()=>{NativeReplyPolicy.RequirePublic(data.RootElement);return Task.CompletedTask;});
        }
        foreach(var field in vectors.RootElement.GetProperty("publicFields").EnumerateArray())
        {
            using var data=JsonDocument.Parse(JsonSerializer.Serialize(new Dictionary<string,string>{{field.GetString()!,"public-fixture"}}));
            NativeReplyPolicy.RequirePublic(data.RootElement);Assert(true);
        }
    }

Console.WriteLine($"Passed {checks} native worker denial and public reply checks. No subprocess, signer, account or network used.");
