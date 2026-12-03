// Local decorator tests only. Reflection constructs a synthetic commit; it does
// not bypass or demonstrate successful vendor attestation/root authorization.
using System.Reflection;
using IMortal.TrustBroker.Security.ConfidentialCompute;

var tests = new (string, Action)[] {
    ("missing dependencies rejected", () => {
        Throws(() => new CommittedOperationReceiptLifecycle(null!, new Publisher()));
        Throws(() => new CommittedOperationReceiptLifecycle(new Authority(), null!));
    }),
    ("null commit never published", () => {
        var a = new Authority(); var p = new Publisher();
        Check(!new CommittedOperationReceiptLifecycle(a,p).TryCommit(null!) && p.Calls == 0 && a.Calls == 0);
    }),
    ("denied durable commit never published", () => {
        var a = new Authority { Allow = false }; var p = new Publisher();
        Check(!new CommittedOperationReceiptLifecycle(a,p).TryCommit(Fixture()) && p.Calls == 0);
    }),
    ("ambiguous commit never published", () => {
        var a = new Authority { Crash = true }; var p = new Publisher();
        Check(!new CommittedOperationReceiptLifecycle(a,p).TryCommit(Fixture()) && p.Calls == 0);
    }),
    ("publish only after commit and never twice", () => {
        var a = new Authority(); var p = new Publisher(); var gate = new CommittedOperationReceiptLifecycle(a,p); var c=Fixture();
        Check(gate.TryCommit(c)); Check(!gate.TryCommit(c)); Check(p.Calls == 1 && a.Calls == 2);
    }),
    ("publisher failure burns committed operation", () => {
        var a = new Authority(); var p = new Publisher { Crash = true }; var gate = new CommittedOperationReceiptLifecycle(a,p); var c=Fixture();
        Check(!gate.TryCommit(c)); Check(!gate.TryCommit(c)); Check(p.Calls == 1);
    }),
    ("publisher denial is not approval", () => {
        var a = new Authority(); var p = new Publisher { Allow = false };
        Check(!new CommittedOperationReceiptLifecycle(a,p).TryCommit(Fixture()));
    }),
    ("missing issuance remains denied", () => {
        var gate = new CommittedOperationReceiptLifecycle(new Authority(),new Publisher());
        Check(!gate.TryIssue(null!,out var issued) && issued is null); Check(!gate.IsCurrent(null!)); Check(!gate.TryBeginProofAttempt(null!));
    })
};
GoogleHsmSignerTests.Run();
ReceiptPublisherTests.Run();
CustodyPublisherTests.Run();
foreach (var (name, run) in tests) { run(); Console.WriteLine($"PASS {name}"); }
Console.WriteLine($"{tests.Length} root bridge decorator checks passed; production authority not installed.");
static void Check(bool result) { if (!result) throw new Exception("Assertion failed"); }
static void Throws(Action action) { try { action(); } catch (ArgumentNullException) { return; } throw new Exception("Expected null rejection"); }
static AuthorizationCommit Fixture() => (AuthorizationCommit)Activator.CreateInstance(typeof(AuthorizationCommit),BindingFlags.Instance|BindingFlags.NonPublic,null,new object?[]{null,null},null)!;
sealed class Authority : IAuthorizationLifecycle {
    public bool Allow = true, Crash; public int Calls; private bool used;
    public bool TryCommit(AuthorizationCommit commit) { Calls++; if (Crash) throw new Exception("synthetic ambiguous outcome"); if (!Allow || used) return false; used=true;return true; }
    public bool TryIssue(RootEvaluationRequest r,out IssuedAuthorization? issued) { issued=null;return false; }
    public bool IsCurrent(IssuedAuthorization i) => false;
}
sealed class Publisher : ICommittedOperationReceiptPublisher {
    public bool Allow = true, Crash; public int Calls;
    public bool TryPublish(AuthorizationCommit c) { Calls++; if (Crash) throw new Exception("synthetic publisher failure");return Allow; }
}
