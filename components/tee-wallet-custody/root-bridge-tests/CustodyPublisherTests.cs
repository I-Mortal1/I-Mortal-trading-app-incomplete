using System.Reflection;
using System.Text.Json;
using IMortal.TrustBroker.Security.ConfidentialCompute;

// Synthetic committed registry and invalid fixture signature, not hardware/root evidence.
static class CustodyPublisherTests
{
 public static void Run()
 {
  var o=new CommittedCustodyOperation(new('1',64),new('2',64),new('3',64),new('4',64),new('5',64),new('6',64),1,1000,1100);
  Check(ScopedCustodyReceiptPublisher.IntentOperation(o)=="imortal-root-custody-commit-v1:e9a2fc44772939a3db2ef1031e1173242aeb3666ab5412a95a448959f352d33e");
  Console.WriteLine("PASS custody intent matches Python canonical binding");
  var registry=new Registry{Operation=o};var signer=new Signer();var store=new Store();var clock=new Clock();
  var publisher=new ScopedCustodyReceiptPublisher(registry,signer,store,clock);var commit=Commit(o);
  Check(publisher.TryPublish(commit));var json=JsonDocument.Parse(store.Payload!).RootElement;
  Check(json.EnumerateObject().Count()==9&&json.GetProperty("protocol").GetString()=="imortal-root-custody-commit-v1"&&json.GetProperty("signer_fingerprint").GetString()==o.SignerFingerprint);
  Console.WriteLine("PASS custody receipt has exact service protocol and HSM fingerprint");
  registry.Operation=o with {SignerFingerprint=new('7',64)};Check(!publisher.TryPublish(commit));Check(signer.Calls==1);registry.Operation=o;
  Console.WriteLine("PASS different HSM signer never reaches receipt signer");
  registry.Current=false;Check(!publisher.TryPublish(commit));Check(signer.Calls==1);registry.Current=true;
  Console.WriteLine("PASS revoked custody scope never reaches signer");
  signer.After=()=>registry.Current=false;Check(!publisher.TryPublish(commit));Check(store.Calls==1);signer.After=null;registry.Current=true;
  Console.WriteLine("PASS custody revocation during sign prevents publication");
  clock.Now=1100;Check(!publisher.TryPublish(commit));Check(store.Calls==1);
  Console.WriteLine("PASS expired custody operation never publishes");
  Console.WriteLine("6 custody publisher checks passed; production dependencies not installed.");
 }
 static void Check(bool value){if(!value)throw new Exception("Custody publisher check failed");}
 static AuthorizationCommit Commit(CommittedCustodyOperation o)
 {
  var time=DateTimeOffset.FromUnixTimeSeconds(1000);
  var intent=new AuthorizationIntent(UmbrellaSecurityDomain.UserRuntime,DeveloperSourceAuthorityMode.None,ScopedCustodyReceiptPublisher.IntentOperation(o),o.WorkloadDigest,ConfidentialPlatformClass.AmdSevSnp);
  var owner=(RootEvaluationRequest)Activator.CreateInstance(typeof(RootEvaluationRequest),BindingFlags.Instance|BindingFlags.NonPublic,null,new object[]{intent,time},null)!;
  var issued=new IssuedAuthorization(owner,new AttestationChallenge("fixture",new byte[32],time,time.AddSeconds(120),ConfidentialPlatformClass.AmdSevSnp,o.WorkloadDigest),new ProjectIntegrityPolicy("fixture","fixture",new byte[32],new byte[32],new byte[32]));
  return (AuthorizationCommit)Activator.CreateInstance(typeof(AuthorizationCommit),BindingFlags.Instance|BindingFlags.NonPublic,null,new object?[]{issued,null},null)!;
 }
 sealed class Registry:ICommittedCustodyOperationRegistry{
  public CommittedCustodyOperation? Operation;public bool Current=true;
  public bool TryResolve(IssuedAuthorization i,out CommittedCustodyOperation? operation){operation=Operation;return true;}
  public bool IsCurrent(IssuedAuthorization i,CommittedCustodyOperation o,long now)=>Current;
 }
 sealed class Clock:ISecurityClock{public long Now=1001;public DateTimeOffset UtcNow=>DateTimeOffset.FromUnixTimeSeconds(Now);}
 sealed class Signer:IProtectedRootReceiptSigner{
  public int Calls;public Action? After;
  public byte[] SignRootReceipt(AuthorizationCommit c,ReadOnlyMemory<byte> data){Calls++;After?.Invoke();return new byte[64];}
 }
 sealed class Store:IPublicOperationReceiptStore{
  public int Calls;public byte[]? Payload;
  public bool TryPublishOnce(string id,string hash,ReadOnlyMemory<byte> data,string signature){Calls++;Payload=data.ToArray();return true;}
 }
}
