using System.Reflection;
using System.Text.Json;
using IMortal.TrustBroker.Security.ConfidentialCompute;

// Tests use no Ed25519 private key. The signer returns an invalid fixture value
// solely to exercise sequencing/serialization; public-key verification is tested
// separately by the Python receiver. This does not establish root provenance.
static class ReceiptPublisherTests
{
    public static void Run()
    {
        var o=new CommittedUserOperation(new('1',64),new('2',64),new('3',64),new('4',64),new('5',64),1,1,1000,1100);
        Check(ScopedOperationReceiptPublisher.IntentOperation(o)=="imortal-root-operation-commit-v1:4c465c0280bee78b1db4568d6edf310b2abea6ee14d98d6ce4c3ebef168cfabe");
        Console.WriteLine("PASS root intent matches Python canonical digest");
        var registry=new Registry { Operation=o };var signer=new Signer();var store=new Store();var clock=new Clock();
        var publisher=new ScopedOperationReceiptPublisher(registry,signer,store,clock);
        Check(publisher.TryPublish(Commit(o)));Check(store.Calls==1 && signer.Calls==1);
        var json=JsonDocument.Parse(store.Payload!).RootElement;
        Check(json.GetProperty("request_digest").GetString()==o.RequestDigest && json.GetProperty("committed_at").GetInt64()==1001 && json.GetProperty("grant_revision").GetInt64()==1);
        Console.WriteLine("PASS exact committed public scope is serialized");
        Check(!publisher.TryPublish(Commit(o,wrongIntent:true)));Check(signer.Calls==1);
        Console.WriteLine("PASS different root intent never reaches signer");
        registry.Current=false;Check(!publisher.TryPublish(Commit(o)));Check(signer.Calls==1);registry.Current=true;
        Console.WriteLine("PASS revoked registry scope never reaches signer");
        signer.After=()=>registry.Current=false;Check(!publisher.TryPublish(Commit(o)));Check(store.Calls==1);signer.After=null;registry.Current=true;
        Console.WriteLine("PASS revocation during sign prevents publication");
        clock.Now=1100;Check(!publisher.TryPublish(Commit(o)));Check(store.Calls==1);clock.Now=1001;
        Console.WriteLine("PASS expired commit never published");
        signer.After=()=>clock.Now=1000;Check(!publisher.TryPublish(Commit(o)));Check(store.Calls==1);
        Console.WriteLine("PASS time rollback during sign prevents publication");
        Console.WriteLine("7 receipt publisher checks passed; fixture signer is not production.");
    }
    static void Check(bool result) { if(!result)throw new Exception("Publisher check failed"); }
    static AuthorizationCommit Commit(CommittedUserOperation o,bool wrongIntent=false)
    {
        var intent=new AuthorizationIntent(UmbrellaSecurityDomain.UserRuntime,DeveloperSourceAuthorityMode.None,
            wrongIntent?"different":ScopedOperationReceiptPublisher.IntentOperation(o),o.WorkloadDigest,ConfidentialPlatformClass.AmdSevSnp);
        var time=DateTimeOffset.FromUnixTimeSeconds(1000);
        var owner=(RootEvaluationRequest)Activator.CreateInstance(typeof(RootEvaluationRequest),BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{intent,time},null)!;
        var issued=new IssuedAuthorization(owner,new AttestationChallenge("test",new byte[32],time,time.AddSeconds(120),ConfidentialPlatformClass.AmdSevSnp,o.WorkloadDigest),new ProjectIntegrityPolicy("test","test",new byte[32],new byte[32],new byte[32]));
        return (AuthorizationCommit)Activator.CreateInstance(typeof(AuthorizationCommit),BindingFlags.Instance|BindingFlags.NonPublic,null,new object?[]{issued,null},null)!;
    }
    sealed class Registry:ICommittedUserOperationRegistry {
        public CommittedUserOperation? Operation;public bool Current=true;
        public bool TryResolve(IssuedAuthorization i,out CommittedUserOperation? o) { o=Operation;return true; }
        public bool IsCurrent(IssuedAuthorization i,CommittedUserOperation o,long now)=>Current;
    }
    sealed class Clock:ISecurityClock { public long Now=1001;public DateTimeOffset UtcNow=>DateTimeOffset.FromUnixTimeSeconds(Now); }
    sealed class Signer:IProtectedRootReceiptSigner {
        public int Calls;public Action? After;
        public byte[] SignRootReceipt(AuthorizationCommit c,ReadOnlyMemory<byte> bytes) { Calls++;After?.Invoke();return new byte[64]; }
    }
    sealed class Store:IPublicOperationReceiptStore {
        public int Calls;public byte[]? Payload;
        public bool TryPublishOnce(string id,string digest,ReadOnlyMemory<byte> bytes,string signature) { Calls++;Payload=bytes.ToArray();return true; }
    }
}
