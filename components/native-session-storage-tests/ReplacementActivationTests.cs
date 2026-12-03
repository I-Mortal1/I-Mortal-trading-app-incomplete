using IMortal.NativeDeviceSession;
using IMortal.NativeSessionStorage;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

internal static class ReplacementActivationTests
{
    internal static async Task<int> Run(byte[] fixture)
    {
        if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException("Linux SQLite fixture only; Windows hardware acceptance is separate.");
        var checks=0;
        void Assert(bool value){if(!value)throw new Exception("Replacement activation invariant failed.");checks++;}
        async Task Deny(Func<Task> call)
        {try{await call();}catch(CryptographicException){checks++;return;}throw new Exception("Unsafe replacement accepted.");}
        void DenySync(Action call)
        {try{call();}catch(CryptographicException){checks++;return;}throw new Exception("Unsafe replacement accepted.");}
        foreach(var recovery in new[]{false,true})
        foreach(var mode in new[]{"success","signature","subject","revision","nonce","expired","closed","context","logout","ciphertext","before-commit","after-commit",
            "expires-before-commit","context-before-commit","cancel-before-commit","close-before-commit"})
        {
            var directory=Path.Combine("/tmp","imortal-replacement-activation-"+Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory,UnixFileMode.UserRead|UnixFileMode.UserWrite|UnixFileMode.UserExecute);
            using var protection=new TestProtection();using var signer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var clock=new Clock();var allowed=true;
            try
            {
                var key=signer.ExportSubjectPublicKeyInfo();var old=JsonNode.Parse(fixture)!.AsObject();
                old["signer_fingerprint"]=Convert.ToHexStringLower(SHA256.HashData(key));
                var subject=old["subject"]!.AsObject().ToDictionary(x=>x.Key,x=>x.Value!.GetValue<string>());
                var profile=new NativeStorageProfile(key,"https://wallet.example",subject["account_ref"],subject["device_ref"],()=>allowed);
                (byte[],byte[],string) Sign(JsonObject value)
                {
                    var payload=Encoding.UTF8.GetBytes(value.ToJsonString());
                    var message=Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(payload).ToArray();
                    var signature=signer.SignData(message,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    return(payload,signature,Convert.ToHexStringLower(SHA256.HashData(message.Concat(signature).ToArray())));
                }
                var (oldPayload,oldSignature,oldDigest)=Sign(old);
                var oldRequest=old["request_digest"]!.GetValue<string>();var oldEnvelope=old["envelope_digest"]!.GetValue<string>();
                var store=DurableNativeSessionStore.CreateForAuthorizedEnrollment(directory,protection,profile,clock);
                Assert(await store.StagePendingAsync(oldRequest,oldEnvelope,Enumerable.Repeat((byte)1,32).ToArray(),default));
                Assert(await store.PromoteIfPendingAsync(oldRequest,oldEnvelope,oldDigest,oldPayload,oldSignature,default));
                var baseline=store.Inspect();
                await store.PrepareReplacementStaging().StageAsync(new string('7',64),new string('8',64),Enumerable.Repeat((byte)2,32).ToArray());
                DenySync(()=>store.PrepareReplacementActivation(subject,new string('9',64),2)); // ACK mandatory.
                DenySync(()=>store.PrepareReplacementActivationRecovery(subject,new string('9',64),2));
                using(var ack=store.PrepareReplacementAcknowledgement())_ = ack.Complete();
                DenySync(()=>store.PrepareReplacementActivation(subject,new string('9',64),1));
                DenySync(()=>store.PrepareReplacementActivation(subject,"invalid",2));
                DenySync(()=>store.PrepareReplacementActivationRecovery(subject,new string('9',64),2)); // Only burned slots.
                DurableNativeSessionStore.ReplacementActivationOperation operation;
                string? abandonedNonce=null;
                if(recovery)
                {
                    using(var interrupted=store.PrepareReplacementActivation(subject,new string('9',64),2))
                        abandonedNonce=JsonNode.Parse(interrupted.GetRequestBytes())!["native_nonce"]!.GetValue<string>();
                    store=DurableNativeSessionStore.OpenExisting(directory,protection,profile,clock);
                    operation=store.PrepareReplacementActivationRecovery(subject,new string('9',64),2);
                }
                else operation=store.PrepareReplacementActivation(subject,new string('9',64),2);
                using var ownedOperation=operation;
                Assert(store.Inspect()==baseline);
                // A fresh instance must not reset/replay the reserved candidate.
                var reopened=DurableNativeSessionStore.OpenExisting(directory,protection,profile,clock);
                DenySync(()=>reopened.PrepareReplacementActivation(subject,new string('9',64),2));
                DenySync(()=>reopened.PrepareReplacementAcknowledgement());
                var request=JsonNode.Parse(operation.GetRequestBytes())!.AsObject();
                if(recovery)Assert(request["native_nonce"]!.GetValue<string>()!=abandonedNonce);
                using var competing=recovery && mode=="success" ? reopened.PrepareReplacementActivationRecovery(subject,new string('9',64),2) : null;
                var competingRequest=competing is null ? null : JsonNode.Parse(competing.GetRequestBytes())!.AsObject();
                var next=old.DeepClone().AsObject();
                foreach(var name in new[]{"request_digest","envelope_digest","native_nonce"})next[name]=request[name]!.DeepClone();
                next["session_commit_digest"]=new string('9',64);next["delivery_commit_digest"]=new string('6',64);
                next["session_revision"]=2;next["issued_at"]=clock.Seconds;next["expires_at"]=clock.Seconds+30;
                if(mode=="subject")next["subject"]!["session_ref"]=new string('9',64);
                if(mode=="revision")next["session_revision"]=3;
                if(mode=="nonce")next["native_nonce"]=recovery ? JsonValue.Create(abandonedNonce) : old["native_nonce"]!.DeepClone();
                var (payload,signature,digest)=Sign(next);
                if(mode=="signature")signature[0]^=1;
                if(mode=="expired")clock.Seconds+=31;
                if(mode=="closed")operation.Dispose();
                if(mode=="context")allowed=false;
                if(mode=="logout")Assert(await store.PrepareLocalLogout().CompleteAsync());
                if(mode=="ciphertext")
                {
                    using var connection=new SqliteConnection("Data Source="+Path.Combine(directory,"session-state.sqlite3")+";Pooling=False");
                    connection.Open();using var command=connection.CreateCommand();command.CommandText="UPDATE replacement SET encrypted=zeroblob(length(encrypted))";command.ExecuteNonQuery();
                }
                if(mode is "before-commit" or "after-commit")store.Fault=point=>{
                    if(point==(mode=="before-commit"?"before-replacement-activation-commit":"after-replacement-activation-commit"))throw new IOException("synthetic uncertain write");};
                using var cancellation=new CancellationTokenSource();
                if(mode.EndsWith("-before-commit",StringComparison.Ordinal))store.Fault=point=>{
                    if(point!="before-replacement-activation-commit")return;
                    if(mode=="expires-before-commit")clock.Seconds+=31;
                    if(mode=="context-before-commit")allowed=false;
                    if(mode=="cancel-before-commit")cancellation.Cancel();
                    if(mode=="close-before-commit")operation.Dispose();
                };
                if(mode=="success")
                {
                    var accepted=await operation.CompleteAsync(payload,signature);Assert(accepted.Revision==2 && accepted.ActivationDigest==digest);
                    Assert(store.Inspect() is {Stage:NativeCredentialStage.Active} status && status.Generation==baseline.Generation+1);
                    var current=DurableNativeSessionStore.OpenExisting(directory,protection,profile,clock);Assert(current.Inspect()==store.Inspect());
                    using var connection=new SqliteConnection("Data Source="+Path.Combine(directory,"session-state.sqlite3")+";Pooling=False");connection.Open();
                    using var command=connection.CreateCommand();command.CommandText="SELECT encrypted FROM credential WHERE slot=1";
                    var plaintext=protection.Unprotect((byte[])command.ExecuteScalar()!);
                    try{using var record=NativeStoredRecord.Decode(plaintext,profile.Digest);Assert(record.Token.All(x=>x==2) && record.Request==new string('7',64));}
                    finally{CryptographicOperations.ZeroMemory(plaintext);}
                    command.CommandText="SELECT count(*) FROM replacement";Assert((long)command.ExecuteScalar()! == 0);
                    if(competing is not null)
                    {
                        var other=next.DeepClone().AsObject();other["native_nonce"]=competingRequest!["native_nonce"]!.DeepClone();
                        Assert(other["native_nonce"]!.GetValue<string>()!=next["native_nonce"]!.GetValue<string>());
                        var (otherPayload,otherSignature,_)=Sign(other);
                        await Deny(()=>competing.CompleteAsync(otherPayload,otherSignature));
                        Assert(DurableNativeSessionStore.OpenExisting(directory,protection,profile,clock).Inspect()==current.Inspect());
                    }
                    await Deny(()=>operation.CompleteAsync(payload,signature));
                }
                else
                {
                    await Deny(()=>operation.CompleteAsync(payload,signature,cancellation.Token));allowed=true;store.Fault=null;
                    var current=DurableNativeSessionStore.OpenExisting(directory,protection,profile,clock);
                    var status=current.Inspect();
                    Assert(status.Stage==(mode=="logout"?NativeCredentialStage.Empty:NativeCredentialStage.Active));
                    Assert(status.Generation==baseline.Generation+(mode is "logout" or "after-commit"?1:0));
                    await Deny(()=>operation.CompleteAsync(payload,signature));
                }
            }
            finally{Directory.Delete(directory,true);}
        }
        return checks;
    }
}
