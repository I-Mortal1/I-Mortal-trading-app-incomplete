using IMortal.NativeDeviceSession;
using IMortal.NativeSessionStorage;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("Run this synthetic fixture on Linux; Windows ACL acceptance is separate.");
var checks = SqlitePolicyTests.Run();
var fixtureCase = 0;
if (args.Contains("--diagnose-first-chance"))
    AppDomain.CurrentDomain.FirstChanceException += (_, e) =>
        Console.Error.WriteLine($"Synthetic diagnostic: case={fixtureCase}; type={e.Exception.GetType().FullName}; method={e.Exception.TargetSite?.Name}");
using var fixture = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "native-session-activation.fixture.json")));
var f = fixture.RootElement;
var payload = Convert.FromBase64String(f.GetProperty("payload_b64").GetString()!);
var signature = Convert.FromBase64String(f.GetProperty("signature_b64").GetString()!);
var spki = Convert.FromBase64String(f.GetProperty("issuer_spki_b64").GetString()!);
using var parsed = JsonDocument.Parse(payload); var p = parsed.RootElement;
var request = p.GetProperty("request_digest").GetString()!; var envelope = p.GetProperty("envelope_digest").GetString()!;
var digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(payload).Concat(signature).ToArray()));
var subject = p.GetProperty("subject").EnumerateObject().ToDictionary(x => x.Name, x => x.Value.GetString()!);
var token = Enumerable.Range(0, 32).Select(x => (byte)x).ToArray(); // Explicit synthetic token.
async Task Reject(Func<Task> call)
{
    try { await call(); } catch (CryptographicException error) { if (error.ToString().Contains("private test detail")) throw new Exception("Error leaked."); checks++; return; }
    throw new Exception("Unsafe store operation accepted.");
}
void RejectSync(Action call)
{
    try { call(); } catch (CryptographicException) { checks++; return; }
    throw new Exception("Unsafe native store accepted.");
}
void Assert(bool pass) { if (!pass) throw new Exception("Native storage invariant failed."); checks++; }
NativeStorageProfile Profile(Func<bool>? current = null, string? account = null) =>
    new(spki, "https://wallet.example", account ?? subject["account_ref"], subject["device_ref"], current ?? (() => true));
string Dir()
{
    var dir = Path.Combine("/tmp", "imortal-native-state-test-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); return dir;
}
void Sql(string dir, string sql, byte[]? data = null)
{
    using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(dir, "session-state.sqlite3"), Pooling = false }.ToString());
    c.Open(); using var command = c.CreateCommand(); command.CommandText = sql;
    if (data is not null) command.Parameters.AddWithValue("$data", data); command.ExecuteNonQuery();
}
byte[] Ciphertext(string dir)
{
    using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(dir, "session-state.sqlite3"), Pooling = false }.ToString());
    c.Open(); using var command = c.CreateCommand(); command.CommandText = "SELECT encrypted FROM credential"; return (byte[])command.ExecuteScalar()!;
}
async Task Promote(DurableNativeSessionStore store)
{
    // Public fixture's native nonce is fixed. Test the store's independent signed
    // assertion checks here; existing protocol tests check the live nonce gate.
    if (!await store.PromoteIfPendingAsync(request, envelope, digest, payload, signature, default)) throw new Exception();
}
async Task Case(Func<string, TestProtection, Clock, Task> run)
{
    var dir = Dir(); using var protection = new TestProtection(); var clock = new Clock();
    fixtureCase++;
    try { await run(dir, protection, clock); }
    catch { Console.Error.WriteLine($"Synthetic native-storage case failed: case={fixtureCase}; completed-checks={checks}"); throw; }
    finally { Directory.Delete(dir, true); }
}
// Child processes share an explicitly public, synthetic fixture encryption key.
if (args.Length == 3 && args[0] is "--synthetic-stage" or "--synthetic-crash-before-commit" or "--synthetic-crash-after-commit")
{
    using var sharedFixture = new TestProtection(Enumerable.Range(0, 32).Select(x => (byte)x).ToArray());
    var store = DurableNativeSessionStore.OpenExisting(args[1], sharedFixture, Profile(), new Clock());
    if (args[0].StartsWith("--synthetic-crash-", StringComparison.Ordinal))
        store.Fault = point => { if (args[0] == "--synthetic-crash-" + point) Environment.Exit(17); };
    var accepted = await store.StagePendingAsync(args[2] == "first" ? request : new string('7', 64), envelope, token, default);
    Environment.ExitCode = accepted ? 0 : 2; return;
}
await Case(async (dir, protection, clock) =>
{
    var profile = Profile(); var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    Assert(store.Inspect() is { Stage: NativeCredentialStage.Empty, Generation: 1 });
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    Assert(store.Inspect() is { Stage: NativeCredentialStage.Pending, Generation: 2 });
    var restart = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    Assert(restart.Inspect().Stage == NativeCredentialStage.Pending);
    await Promote(restart); Assert(restart.Inspect() is { Stage: NativeCredentialStage.Active, Generation: 3 });
    // The promotion assertion is short-lived; a persisted activated record does
    // not disappear at that deadline, and is never itself account authority.
    clock.Seconds += 60;
    var again = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    Assert(again.Inspect().Stage == NativeCredentialStage.Active);
    Assert(!await again.ClearIfCurrentAsync(request, default));
    Assert(!await again.ClearIfActivationCurrentAsync(request, new string('0', 64), default));
    Assert(!await again.ClearIfActivationCurrentAsync(new string('0', 64), digest, default));
    Assert(await again.ClearIfActivationCurrentAsync(request, digest, default));
    Assert(again.Inspect() is { Stage: NativeCredentialStage.Empty, Generation: 4 });
    Assert(!await again.StagePendingAsync(request, envelope, token, default));
    Assert(await again.StagePendingAsync(new string('3', 64), envelope, token, default));
    Assert(!await again.ClearIfCurrentAsync(request, default));
    Assert(!await again.ClearIfActivationCurrentAsync(request, digest, default));
    Assert(again.Inspect().Stage == NativeCredentialStage.Pending);
    Assert(!again.ToString().Contains(dir));
    RejectSync(() => DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock));
    Assert(again.Inspect().Stage == NativeCredentialStage.Pending);
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    Assert(!await store.StagePendingAsync(new string('4', 64), envelope, token, default));
    Assert(!await store.PromoteIfPendingAsync(request, new string('5', 64), digest, payload, signature, default));
    var tampered = signature.ToArray(); tampered[0] ^= 1;
    await Reject(() => store.PromoteIfPendingAsync(request, envelope, digest, payload, tampered, default));
    Assert(store.Inspect().Stage == NativeCredentialStage.Pending);
    await Reject(() => store.PromoteIfPendingAsync(request, envelope, new string('0', 64), payload, signature, default));
    Assert(store.Inspect().Stage == NativeCredentialStage.Pending);
    clock.Seconds += 30;
    await Reject(() => store.PromoteIfPendingAsync(request, envelope, digest, payload, signature, default));
    Assert(store.Inspect().Stage == NativeCredentialStage.Pending);
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    protection.AfterProtect = () => clock.Seconds += 30;
    await Reject(() => store.PromoteIfPendingAsync(request, envelope, digest, payload, signature, default));
    protection.AfterProtect = null;
    Assert(store.Inspect().Stage == NativeCredentialStage.Pending);
});
await Case(async (dir, protection, clock) =>
{
    var current = true; var profile = Profile(() => current);
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    current = false;
    await Reject(() => store.StagePendingAsync(request, envelope, token, default));
    current = true; Assert(store.Inspect().Stage == NativeCredentialStage.Empty);
    protection.AfterProtect = () => current = false;
    await Reject(() => store.StagePendingAsync(request, envelope, token, default));
    protection.AfterProtect = null; current = true;
    Assert(store.Inspect().Stage == NativeCredentialStage.Empty);
});
foreach (var point in new[] { "before-commit", "after-commit" }) await Case(async (dir, protection, clock) =>
{
    var profile = Profile(); var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    store.Fault = stage => { if (stage == point) throw new IOException("private test detail"); };
    await Reject(() => store.StagePendingAsync(request, envelope, token, default));
    RejectSync(() => store.Inspect()); // No uncertain success and no automatic retry.
    await Reject(() => store.StagePendingAsync(request, envelope, token, default));
    var reviewed = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    Assert(reviewed.Inspect().Stage == (point == "before-commit" ? NativeCredentialStage.Empty : NativeCredentialStage.Pending));
    Assert(reviewed.Inspect().Stage != NativeCredentialStage.Active);
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    var canceled = new CancellationToken(true);
    await Reject(() => store.StagePendingAsync(request, envelope, token, canceled));
    Assert(store.Inspect().Stage == NativeCredentialStage.Empty);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    clock.Seconds--;
    RejectSync(() => store.Inspect());
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    using var wrong = new TestProtection();
    RejectSync(() => DurableNativeSessionStore.OpenExisting(dir, wrong, Profile(), clock));
    RejectSync(() => DurableNativeSessionStore.OpenExisting(dir, protection, Profile(account: new string('6', 64)), clock));
    var blob = Ciphertext(dir); blob[^1] ^= 1;
    Sql(dir, "UPDATE credential SET encrypted=$data", blob);
    RejectSync(() => store.Inspect());
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    Sql(dir, "UPDATE credential SET generation=generation+1"); RejectSync(() => store.Inspect());
});
await Case((dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Sql(dir, "CREATE TABLE injected(data TEXT)"); RejectSync(() => store.Inspect());
    return Task.CompletedTask;
});
await Case(async (dir, protection, clock) =>
{
    var profile = Profile(); var first = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    var second = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    // A competing connection may be denied before any write (private journal
    // validation/SQLite contention). That safe outcome is not a successful
    // staging result. Never convert an uncertain-write exception into false.
    async Task<bool> Stage(DurableNativeSessionStore store, string requested)
    {
        try { return await store.StagePendingAsync(requested, envelope, token, default); }
        catch (CryptographicException error) when (error.Message == "Native store operation denied.") { return false; }
    }
    var results = await Task.WhenAll(Task.Run(() => Stage(first, request)),
        Task.Run(() => Stage(second, new string('7', 64))));
    Assert(results.Count(x => x) == 1); Assert(first.Inspect().Generation == 2);
});
await Case(async (dir, protection, clock) =>
{
    var profile = Profile(); var first = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    var second = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    using var entered = new ManualResetEventSlim(); using var release = new ManualResetEventSlim();
    first.Fault = point => { if (point == "before-commit") { entered.Set(); if (!release.Wait(TimeSpan.FromSeconds(10))) throw new Exception("Synthetic writer release timed out."); } };
    var winner = Task.Run(() => first.StagePendingAsync(request, envelope, token, default));
    var accepted = false;
    try
    {
        Assert(entered.Wait(TimeSpan.FromSeconds(5)));
        try { await Task.Run(() => second.StagePendingAsync(new string('7',64), envelope, token, default)); throw new Exception("Contended writer did not deny."); }
        catch (CryptographicException error) when (error.Message == "Native store operation denied.") { checks++; }
    }
    finally { release.Set(); accepted = await winner; }
    Assert(accepted); Assert(first.Inspect() is { Stage: NativeCredentialStage.Pending, Generation: 2 });
    Assert(second.Inspect() is { Stage: NativeCredentialStage.Pending, Generation: 2 });
    Assert(!await second.StagePendingAsync(new string('7',64), envelope, token, default));
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    await Reject(() => store.StagePendingAsync("bad", envelope, token, default));
    await Reject(() => store.StagePendingAsync(request, envelope, new byte[31], default));
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    // Raw bytes and Base64 token must never reach database or rollback journals.
    foreach (var file in Directory.GetFiles(dir))
    {
        var data = File.ReadAllBytes(file);
        Assert(data.AsSpan().IndexOf(token) < 0);
        Assert(!Encoding.UTF8.GetString(data).Contains(Convert.ToBase64String(token)));
    }
});
{
    var dir = Dir(); using var protection = new TestProtection();
    try
    {
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead);
        RejectSync(() => DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), new Clock()));
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var link = dir + "-link"; Directory.CreateSymbolicLink(link, dir);
        try { RejectSync(() => DurableNativeSessionStore.CreateForAuthorizedEnrollment(link, protection, Profile(), new Clock())); }
        finally { Directory.Delete(link); }
    }
    finally { Directory.Delete(dir, true); }
}
foreach (var suffix in new[] { "-journal", "-wal", "-shm" })
    await Case((dir, protection, clock) =>
    {
        var profile = Profile();
        var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
        var sidecar = Path.Combine(dir, "session-state.sqlite3" + suffix);
        var missing = Path.Combine(dir, "must-not-be-created");
        File.CreateSymbolicLink(sidecar, missing);
        try
        {
            RejectSync(() => store.Inspect());
            RejectSync(() => DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock));
            Assert(!File.Exists(missing));
        }
        finally { File.Delete(sidecar); }
        Assert(store.Inspect().Stage == NativeCredentialStage.Empty);
        return Task.CompletedTask;
    });
{
    var dir = Dir();
    using var protection = new TestProtection(Enumerable.Range(0, 32).Select(x => (byte)x).ToArray());
    try
    {
        var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), new Clock());
        System.Diagnostics.Process Start(string label)
        {
            var start = new System.Diagnostics.ProcessStartInfo("dotnet") { UseShellExecute = false,
                RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var value in new[] { System.Reflection.Assembly.GetExecutingAssembly().Location, "--synthetic-stage", dir, label }) start.ArgumentList.Add(value);
            return System.Diagnostics.Process.Start(start)!;
        }
        using var first = Start("first"); using var second = Start("second");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await Task.WhenAll(first.WaitForExitAsync(deadline.Token), second.WaitForExitAsync(deadline.Token));
        var exits = new[] { first.ExitCode, second.ExitCode }.Order().ToArray();
        Assert(exits.SequenceEqual(new[] { 0, 2 }));
        Assert(store.Inspect() is { Stage: NativeCredentialStage.Pending, Generation: 2 });
    }
    finally { Directory.Delete(dir, true); }
}
foreach (var point in new[] { "before-commit", "after-commit" }) await Case(async (dir, protection, clock) =>
{
    var profile = Profile(); var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    store.Fault = stage => { if (stage == point) throw new IOException("private test detail"); };
    await Reject(() => store.PromoteIfPendingAsync(request, envelope, digest, payload, signature, default));
    RejectSync(() => store.Inspect());
    var reviewed = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    Assert(reviewed.Inspect().Stage == (point == "before-commit" ? NativeCredentialStage.Pending : NativeCredentialStage.Active));
    // A local Active record after an uncertain commit is NOT an authorization
    // result. No API here releases its token, including after a process restart.
});
foreach (var point in new[] { "before-commit", "after-commit" })
{
    var dir = Dir(); using var protection = new TestProtection(Enumerable.Range(0, 32).Select(x => (byte)x).ToArray());
    try
    {
        _ = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), new Clock());
        var start = new System.Diagnostics.ProcessStartInfo("dotnet") { UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var value in new[] { System.Reflection.Assembly.GetExecutingAssembly().Location, "--synthetic-crash-" + point, dir, "first" }) start.ArgumentList.Add(value);
        using var child = System.Diagnostics.Process.Start(start)!;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await child.WaitForExitAsync(deadline.Token);
        Assert(child.ExitCode == 17);
        var reviewed = DurableNativeSessionStore.OpenExisting(dir, protection, Profile(), new Clock());
        Assert(reviewed.Inspect().Stage == (point == "before-commit" ? NativeCredentialStage.Empty : NativeCredentialStage.Pending));
        Assert(reviewed.Inspect().Stage != NativeCredentialStage.Active);
    }
    finally { Directory.Delete(dir, true); }
}
// Real public native interfaces -> encrypted SQLite -> signed activation.
// All asymmetric/session keys here are synthetic fixtures, never enrollment.
await Case(async (dir, protection, clock) =>
{
    using var testIssuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var publicKey = testIssuer.ExportSubjectPublicKeyInfo();
    var profile = new NativeStorageProfile(publicKey, "https://wallet.example", subject["account_ref"], subject["device_ref"], () => true);
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    var commit = p.GetProperty("session_commit_digest").GetString()!;
    using var recipient = new NativeSessionRecipient(subject, commit, new string('f', 64), clock.Seconds + 60, () => true, clock);
    var requestBytes = recipient.GetRequestBytes();
    using var requestDoc = JsonDocument.Parse(requestBytes);
    var recipientSpki = Convert.FromBase64String(requestDoc.RootElement.GetProperty("recipient_spki").GetString()!);
    var requestHash = Convert.ToHexStringLower(SHA256.HashData(requestBytes));
    using var receiver = ECDiffieHellman.Create(); receiver.ImportSubjectPublicKeyInfo(recipientSpki, out _);
    using var sender = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    var senderText = Convert.ToBase64String(sender.ExportSubjectPublicKeyInfo());
    var shared = sender.DeriveRawSecretAgreement(receiver.PublicKey);
    var derived = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, Convert.FromHexString(requestHash), Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-TOKEN:V1\0"));
    var nonce = RandomNumberGenerator.GetBytes(12); var sealedToken = new byte[48];
    byte[] Canonical(SortedDictionary<string, object> values) => JsonSerializer.SerializeToUtf8Bytes(values,
        new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    var header = Canonical(new(StringComparer.Ordinal) { ["protocol"] = "imortal-native-session-envelope-v1", ["request_digest"] = requestHash, ["sender_spki"] = senderText });
    using (var aes = new AesGcm(derived, 16)) aes.Encrypt(nonce, token, sealedToken.AsSpan(0, 32), sealedToken.AsSpan(32), header);
    var wire = Canonical(new(StringComparer.Ordinal) { ["protocol"] = "imortal-native-session-envelope-v1", ["request_digest"] = requestHash,
        ["sender_spki"] = senderText, ["nonce"] = Convert.ToBase64String(nonce), ["ciphertext"] = Convert.ToBase64String(sealedToken) });
    var receipt = await recipient.AcceptAsync(wire, store);
    Assert(store.Inspect() is { Stage: NativeCredentialStage.Pending, Generation: 2 });
    Assert(receipt.Acknowledgement == Convert.ToBase64String(HMACSHA256.HashData(token, Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-STORED:V1\n" + receipt.EnvelopeDigest))));
    using var activation = new NativeSessionActivation(publicKey, "https://wallet.example", subject, receipt, commit, 1, () => true, clock);
    using var activationRequest = JsonDocument.Parse(activation.GetRequestBytes());
    var activationPayload = Canonical(new(StringComparer.Ordinal) {
        ["protocol"] = "imortal-native-session-activation-v1", ["audience"] = "https://wallet.example", ["subject"] = subject,
        ["request_digest"] = requestHash, ["envelope_digest"] = receipt.EnvelopeDigest, ["delivery_commit_digest"] = new string('1', 64),
        ["session_commit_digest"] = commit, ["session_revision"] = 1, ["native_nonce"] = activationRequest.RootElement.GetProperty("native_nonce").GetString()!,
        ["issued_at"] = clock.Seconds, ["expires_at"] = clock.Seconds + 30,
        ["signer_fingerprint"] = Convert.ToHexStringLower(SHA256.HashData(publicKey)), ["scope"] = "account-session-only" });
    var proof = testIssuer.SignData(Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(activationPayload).ToArray(), HashAlgorithmName.SHA256,
        DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    var activated = await activation.AcceptAsync(activationPayload, proof, store);
    Assert(store.Inspect() is { Stage: NativeCredentialStage.Active, Generation: 3 });
    var restart = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    Assert(restart.Inspect().Stage == NativeCredentialStage.Active);
    Assert(!await restart.ClearIfCurrentAsync(receipt.RequestDigest, default));
    Assert(await restart.ClearIfActivationCurrentAsync(receipt.RequestDigest, activated.ActivationDigest, default));
    CryptographicOperations.ZeroMemory(shared); CryptographicOperations.ZeroMemory(derived);
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    using var empty = store.PrepareLocalLogout();
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    Assert(!await empty.CompleteAsync()); // Empty capture cannot clear a later login.
    using var pending = store.PrepareLocalLogout();
    await Promote(store);
    Assert(!await pending.CompleteAsync()); // Promotion changes the generation.
    Assert(store.Inspect().Stage == NativeCredentialStage.Active);
    using var active = store.PrepareLocalLogout();
    using var stale = store.PrepareLocalLogout();
    Assert(await active.CompleteAsync());
    Assert(store.Inspect().Stage == NativeCredentialStage.Empty);
    Assert(await store.StagePendingAsync(new string('9', 64), envelope, token, default));
    Assert(!await stale.CompleteAsync());
    Assert(store.Inspect().Stage == NativeCredentialStage.Pending);
    await Reject(() => active.CompleteAsync());
    using var cancelled = store.PrepareLocalLogout(); cancelled.Dispose();
    await Reject(() => cancelled.CompleteAsync());
    using var logout = store.PrepareLocalLogout();
    Assert(await logout.CompleteAsync());
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    using var logout = store.PrepareLocalLogout();
    using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
    await Reject(() => logout.CompleteAsync(cancelled.Token));
    Assert(store.Inspect().Stage == NativeCredentialStage.Pending);
    await Reject(() => logout.CompleteAsync());
});
await Case(async (dir, protection, clock) =>
{
    var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    using var logout = store.PrepareLocalLogout();
    store.Fault = point => { if (point == "after-commit") throw new IOException("private test detail"); };
    await Reject(() => logout.CompleteAsync());
    RejectSync(() => store.Inspect());
    var reopened = DurableNativeSessionStore.OpenExisting(dir, protection, Profile(), clock);
    Assert(reopened.Inspect().Stage == NativeCredentialStage.Empty);
    Assert(await reopened.StagePendingAsync(new string('8', 64), envelope, token, default));
    await Reject(() => logout.CompleteAsync());
    Assert(reopened.Inspect().Stage == NativeCredentialStage.Pending);
});
foreach (var tamper in new[] { "signature", "request", "future-receipt" })
    await Case(async (dir, protection, clock) =>
    {
        var profile = Profile();
        var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
        Assert(await store.StagePendingAsync(request, envelope, token, default)); await Promote(store);
        var plaintext = protection.Unprotect(Ciphertext(dir));
        using var record = NativeStoredRecord.Decode(plaintext, profile.Digest);
        CryptographicOperations.ZeroMemory(plaintext);
        if (tamper == "signature")
        {
            record.Signature[0] ^= 1;
            record.Activation = Convert.ToHexStringLower(SHA256.HashData(
                Encoding.ASCII.GetBytes(NativeSessionActivation.Domain).Concat(record.Payload).Concat(record.Signature).ToArray()));
        }
        else if (tamper == "request") record.Request = new string('9', 64);
        else
        {
            // A freshly opened store has no in-memory clock history. Make the
            // envelope dates plausible while keeping the genuine issuer receipt
            // one second in the future; its signature must not bypass time checks.
            clock.Seconds--;
            record.Created = record.Updated = clock.Seconds;
        }
        var modified = record.Encode(profile.Digest);
        try { Sql(dir, "UPDATE credential SET encrypted=$data WHERE slot=1", protection.Protect(modified)); }
        finally { CryptographicOperations.ZeroMemory(modified); }
        RejectSync(() => DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock));
        RejectSync(() => store.PrepareLocalLogout());
    });
// Independent persisted-receipt verification must reject future-issued evidence,
// even when the encrypted record itself predates the receipt. This is separate
// from an in-process store's clock rollback check and the live promotion gate.
using (var record = new NativeStoredRecord {
    Created = 1699999990, Request = request, Envelope = envelope,
    Payload = payload.ToArray(), Signature = signature.ToArray(), Activation = digest })
{
    var profile = Profile();
    RejectSync(() => profile.Verify(record, 1699999999, atPromotion: false));
    profile.Verify(record, 1700000000, atPromotion: false); checks++;
    profile.Verify(record, 1700003600, atPromotion: false); checks++;
    RejectSync(() => profile.Verify(record, 1700003600, atPromotion: true));
}
int CandidateCount(string dir)
{
    using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(dir, "session-state.sqlite3"), Pooling = false }.ToString());
    c.Open(); using var q = c.CreateCommand(); q.CommandText = "SELECT count(*) FROM replacement"; return Convert.ToInt32(q.ExecuteScalar());
}
await Case(async (dir, protection, clock) =>
{
    var profile = Profile(); var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    RejectSync(() => store.PrepareReplacementStaging());
    Assert(await store.StagePendingAsync(request, envelope, token, default));
    RejectSync(() => store.PrepareReplacementStaging());
    await Promote(store);
    var before = Ciphertext(dir); var state = store.Inspect();
    using var candidate = store.PrepareReplacementStaging();
    using var stale = store.PrepareReplacementStaging();
    await candidate.StageAsync(new string('7', 64), new string('8', 64), token);
    Assert(store.Inspect() == state && before.SequenceEqual(Ciphertext(dir)) && CandidateCount(dir) == 1);
    // Candidate ciphertext is independently hardware-encrypted and binds the old
    // activation digest plus exact active generation. Synthetic protection only.
    using (var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(dir, "session-state.sqlite3"), Pooling = false }.ToString()))
    {
        c.Open(); using var q = c.CreateCommand(); q.CommandText = "SELECT encrypted FROM replacement";
        var plaintext = protection.Unprotect((byte[])q.ExecuteScalar()!);
        try
        {
            Assert(Convert.ToHexStringLower(plaintext.AsSpan(0,32)) == digest);
            using var pending = NativeStoredRecord.Decode(plaintext.AsSpan(32).ToArray(), profile.Digest);
            Assert(pending.Generation == state.Generation && pending.Stage == NativeCredentialStage.Pending && pending.Token.SequenceEqual(token));
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
    await Reject(() => candidate.StageAsync(new string('7', 64), new string('8', 64), token));
    await Reject(() => stale.StageAsync(new string('9', 64), new string('6', 64), token));
    var reopened = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    Assert(reopened.Inspect() == state && CandidateCount(dir) == 1);
    using var logout = reopened.PrepareLocalLogout(); Assert(await logout.CompleteAsync());
    Assert(CandidateCount(dir) == 0 && reopened.Inspect().Stage == NativeCredentialStage.Empty);
});
foreach (var mode in new[] { "logout", "new-login", "closed", "cancelled", "old-request", "old-envelope", "short-token" })
    await Case(async (dir, protection, clock) =>
    {
        var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
        Assert(await store.StagePendingAsync(request, envelope, token, default)); await Promote(store);
        using var op = store.PrepareReplacementStaging();
        if (mode is "logout" or "new-login")
        {
            Assert(await store.PrepareLocalLogout().CompleteAsync());
            if (mode == "new-login") Assert(await store.StagePendingAsync(new string('6', 64), envelope, token, default));
        }
        if (mode == "closed") op.Dispose();
        using var cancellation = new CancellationTokenSource(); if (mode == "cancelled") cancellation.Cancel();
        var before = Ciphertext(dir); var state = store.Inspect();
        await Reject(() => op.StageAsync(mode == "old-request" ? request : new string('7', 64),
            mode == "old-envelope" ? envelope : new string('8', 64), mode == "short-token" ? new byte[31] : token, cancellation.Token));
        Assert(CandidateCount(dir) == 0 && store.Inspect() == state && before.SequenceEqual(Ciphertext(dir)));
        await Reject(() => op.StageAsync(new string('7', 64), new string('8', 64), token));
    });
// Closing an already consumed operation must still cancel in-flight staging.
// A committed candidate cannot be rolled back; withhold success and fence the
// uncertain instance, then inspect it through a fresh protected store.
foreach (var point in new[] { "protect", "before-replacement-commit", "after-replacement-commit" })
foreach (var close in new[] { true, false })
    await Case(async (dir, protection, clock) =>
    {
        var profile = Profile(); var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
        Assert(await store.StagePendingAsync(request, envelope, token, default)); await Promote(store);
        var before = Ciphertext(dir); var state = store.Inspect();
        using var op = store.PrepareReplacementStaging();
        using var cancellation = new CancellationTokenSource();
        void Cancel() { if (close) op.Dispose(); else cancellation.Cancel(); }
        if (point == "protect") protection.AfterProtect = Cancel;
        else store.Fault = phase => { if (phase == point) Cancel(); };
        try { await Reject(() => op.StageAsync(new string('7',64), new string('8',64), token, cancellation.Token)); }
        finally { protection.AfterProtect = null; store.Fault = null; }
        if (point != "protect") RejectSync(() => store.Inspect());
        else Assert(store.Inspect() == state);
        var reopened = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
        Assert(reopened.Inspect() == state && before.SequenceEqual(Ciphertext(dir)));
        Assert(CandidateCount(dir) == (point == "after-replacement-commit" ? 1 : 0));
        await Reject(() => op.StageAsync(new string('7',64), new string('8',64), token));
    });
foreach (var fault in new[] { "before-replacement-commit", "after-replacement-commit" })
    await Case(async (dir, protection, clock) =>
    {
        var profile = Profile(); var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
        Assert(await store.StagePendingAsync(request, envelope, token, default)); await Promote(store);
        var before = Ciphertext(dir); var state = store.Inspect();
        using var op = store.PrepareReplacementStaging();
        store.Fault = point => { if (point == fault) throw new IOException("private test detail"); };
        await Reject(() => op.StageAsync(new string('7', 64), new string('8', 64), token));
        RejectSync(() => store.Inspect());
        var reopened = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
        Assert(reopened.Inspect() == state && before.SequenceEqual(Ciphertext(dir)));
        Assert(CandidateCount(dir) == (fault == "after-replacement-commit" ? 1 : 0));
        Assert(await reopened.PrepareLocalLogout().CompleteAsync()); Assert(CandidateCount(dir) == 0);
    });
await Case((dir, protection, clock) =>
{
    _ = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, Profile(), clock);
    Sql(dir, "PRAGMA user_version=1");
    var before = Ciphertext(dir);
    RejectSync(() => DurableNativeSessionStore.OpenExisting(dir, protection, Profile(), clock));
    Assert(before.SequenceEqual(Ciphertext(dir)));
    return Task.CompletedTask;
});

string CandidateStage(string dir)
{
    using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(dir, "session-state.sqlite3"), Pooling = false }.ToString());
    c.Open(); using var q = c.CreateCommand(); q.CommandText = "SELECT stage FROM replacement"; return (string)q.ExecuteScalar()!;
}
await Case(async (dir, protection, clock) =>
{
    var profile = Profile(); var store = DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir, protection, profile, clock);
    RejectSync(() => store.PrepareReplacementAcknowledgement());
    Assert(await store.StagePendingAsync(request, envelope, token, default)); await Promote(store);
    RejectSync(() => store.PrepareReplacementAcknowledgement());
    await store.PrepareReplacementStaging().StageAsync(new string('7',64), new string('8',64), token);
    var active = Ciphertext(dir); var status = store.Inspect();
    using var ack = store.PrepareReplacementAcknowledgement();
    Assert(CandidateStage(dir) == "ack-preparing");
    var reopened = DurableNativeSessionStore.OpenExisting(dir, protection, profile, clock);
    RejectSync(() => reopened.PrepareReplacementAcknowledgement());
    byte[]? borrowed = null;
    protection.AfterUnprotect = bytes => { if (bytes.Length > 40 && bytes.AsSpan(32,8).SequenceEqual("IMNS001\0"u8)) borrowed = bytes; };
    var receipt = ack.Complete();
    Assert(receipt.RequestDigest == new string('7',64) && receipt.EnvelopeDigest == new string('8',64));
    var expected = HMACSHA256.HashData(token,Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-STORED:V1\n" + new string('8',64)));
    try { Assert(receipt.Acknowledgement == Convert.ToBase64String(expected)); }
    finally { CryptographicOperations.ZeroMemory(expected); }
    Assert(borrowed is not null && borrowed.All(b => b == 0));
    Assert(!receipt.ToString().Contains(receipt.Acknowledgement));
    Assert(CandidateStage(dir) == "ack-prepared" && store.Inspect() == status && active.SequenceEqual(Ciphertext(dir)));
    RejectSync(() => ack.Complete()); RejectSync(() => reopened.PrepareReplacementAcknowledgement());
    Assert(await reopened.PrepareLocalLogout().CompleteAsync()); Assert(CandidateCount(dir) == 0);
});
foreach (var mode in new[] { "close", "cancel", "expire", "logout", "new-login", "changed-cipher", "hardware-error", "logout-during-hardware" })
    await Case(async (dir, protection, clock) =>
    {
        var profile=Profile(); var store=DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir,protection,profile,clock);
        Assert(await store.StagePendingAsync(request,envelope,token,default)); await Promote(store);
        await store.PrepareReplacementStaging().StageAsync(new string('7',64),new string('8',64),token);
        using var operation=store.PrepareReplacementAcknowledgement();
        if (mode=="close") operation.Dispose();
        if (mode=="expire") clock.Seconds+=60;
        if (mode is "logout" or "new-login")
        {
            Assert(await store.PrepareLocalLogout().CompleteAsync());
            if (mode=="new-login") Assert(await store.StagePendingAsync(new string('6',64),envelope,token,default));
        }
        if (mode=="changed-cipher") Sql(dir,"UPDATE replacement SET encrypted=zeroblob(length(encrypted))");
        var hardwareCalls=0; byte[]? borrowed=null;
        protection.AfterUnprotect=bytes =>
        {
            if (bytes.Length<=40 || !bytes.AsSpan(32,8).SequenceEqual("IMNS001\0"u8)) return;
            hardwareCalls++;borrowed=bytes;
            if (mode=="hardware-error") throw new CryptographicException("private test detail");
            if (mode=="logout-during-hardware")
            {
                protection.AfterUnprotect=null;
                if (!store.PrepareLocalLogout().CompleteAsync().GetAwaiter().GetResult()) throw new Exception();
            }
        };
        using var cancellation=new CancellationTokenSource();if (mode=="cancel")cancellation.Cancel();
        RejectSync(() => operation.Complete(cancellation.Token));
        if (borrowed is not null) Assert(borrowed.All(b => b==0));
        if (mode is "close" or "cancel" or "expire" or "logout" or "new-login" or "changed-cipher") Assert(hardwareCalls==0);
        var reopened=DurableNativeSessionStore.OpenExisting(dir,protection,profile,clock);
        RejectSync(() => reopened.PrepareReplacementAcknowledgement());
        RejectSync(() => operation.Complete());
        Assert(reopened.Inspect().Stage==(mode is "logout" or "logout-during-hardware" ? NativeCredentialStage.Empty : mode=="new-login" ? NativeCredentialStage.Pending : NativeCredentialStage.Active));
    });
foreach (var fault in new[] { "before-replacement-ack-reserve", "after-replacement-ack-reserve", "before-replacement-ack-commit", "after-replacement-ack-commit" })
    await Case(async (dir, protection, clock) =>
    {
        var profile=Profile();var store=DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir,protection,profile,clock);
        Assert(await store.StagePendingAsync(request,envelope,token,default));await Promote(store);
        await store.PrepareReplacementStaging().StageAsync(new string('7',64),new string('8',64),token);
        var active=Ciphertext(dir);var status=store.Inspect();
        store.Fault=point => { if(point==fault)throw new IOException("private test detail"); };
        if(fault.EndsWith("reserve")) RejectSync(() => store.PrepareReplacementAcknowledgement());
        else { using var operation=store.PrepareReplacementAcknowledgement();RejectSync(() => operation.Complete()); }
        RejectSync(() => store.Inspect());
        var reopened=DurableNativeSessionStore.OpenExisting(dir,protection,profile,clock);
        Assert(reopened.Inspect()==status && active.SequenceEqual(Ciphertext(dir)));
        Assert(CandidateStage(dir)==(fault=="before-replacement-ack-reserve" ? "pending" : fault=="after-replacement-ack-commit" ? "ack-prepared" : "ack-preparing"));
        if(fault!="before-replacement-ack-reserve")RejectSync(() => reopened.PrepareReplacementAcknowledgement());
    });
await Case((dir,protection,clock) =>
{
    _=DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir,protection,Profile(),clock);
    Sql(dir,"PRAGMA user_version=2");
    RejectSync(() => DurableNativeSessionStore.OpenExisting(dir,protection,Profile(),clock));
    return Task.CompletedTask;
});

foreach (var tamper in new[] { "predecessor", "generation", "request" })
    await Case(async (dir,protection,clock) =>
    {
        var profile=Profile();var store=DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir,protection,profile,clock);
        Assert(await store.StagePendingAsync(request,envelope,token,default));await Promote(store);
        await store.PrepareReplacementStaging().StageAsync(new string('7',64),new string('8',64),token);
        byte[] encoded;
        using(var c=new SqliteConnection(new SqliteConnectionStringBuilder { DataSource=Path.Combine(dir,"session-state.sqlite3"),Pooling=false }.ToString()))
        {
            c.Open();using var q=c.CreateCommand();q.CommandText="SELECT encrypted FROM replacement";
            encoded=protection.Unprotect((byte[])q.ExecuteScalar()!);
        }
        try
        {
            if(tamper=="predecessor")encoded[0]^=1;
            else
            {
                var body=encoded.AsSpan(32).ToArray(); NativeStoredRecord candidate;
                try { candidate=NativeStoredRecord.Decode(body,profile.Digest); }
                finally { CryptographicOperations.ZeroMemory(body); }
                using(candidate)
                {
                    if(tamper=="generation")candidate.Generation++;else candidate.Request=request;
                    var next=candidate.Encode(profile.Digest);
                    try { next.CopyTo(encoded,32); }
                    finally { CryptographicOperations.ZeroMemory(next); }
                }
            }
            Sql(dir,"UPDATE replacement SET encrypted=$data WHERE slot=1",protection.Protect(encoded));
        }
        finally { CryptographicOperations.ZeroMemory(encoded); }
        var active=Ciphertext(dir);var status=store.Inspect();
        using var operation=store.PrepareReplacementAcknowledgement();
        RejectSync(() => operation.Complete());
        Assert(store.Inspect()==status && active.SequenceEqual(Ciphertext(dir)) && CandidateStage(dir)=="ack-preparing");
        RejectSync(() => store.PrepareReplacementAcknowledgement());
    });
await Case(async (dir,protection,clock) =>
{
    var current=true;var profile=Profile(() => current);
    var store=DurableNativeSessionStore.CreateForAuthorizedEnrollment(dir,protection,profile,clock);
    Assert(await store.StagePendingAsync(request,envelope,token,default));await Promote(store);
    await store.PrepareReplacementStaging().StageAsync(new string('7',64),new string('8',64),token);
    using var operation=store.PrepareReplacementAcknowledgement();
    protection.AfterUnprotect=bytes => { if(bytes.Length>40 && bytes.AsSpan(32,8).SequenceEqual("IMNS001\0"u8))current=false; };
    RejectSync(() => operation.Complete()); current=true;protection.AfterUnprotect=null;
    Assert(store.Inspect().Stage==NativeCredentialStage.Active && CandidateStage(dir)=="ack-preparing");
    RejectSync(() => store.PrepareReplacementAcknowledgement());
});

checks += ReplacementEvidenceTests.Run(payload);
checks += await ReplacementActivationTests.Run(payload);
checks += await HandshakeTests.Run();
Console.WriteLine($"Passed {checks} durable native storage checks. Synthetic encryption keys, real local SQLite; no hardware enrollment, cloud or account activation.");

sealed class Clock : TimeProvider
{
    public long Seconds = 1700000000;
    public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(Seconds);
}
sealed class TestProtection : NativeRecordProtection, IDisposable
{
    private readonly byte[] key;
    public TestProtection(byte[]? publicTestKey = null) => key = publicTestKey?.ToArray() ?? RandomNumberGenerator.GetBytes(32);
    public Action? AfterProtect;
    public Action<byte[]>? AfterUnprotect;
    internal override byte[] Protect(byte[] plaintext)
    {
        var result = new byte[28 + plaintext.Length]; RandomNumberGenerator.Fill(result.AsSpan(0, 12));
        using var aes = new AesGcm(key, 16); aes.Encrypt(result.AsSpan(0, 12), plaintext, result.AsSpan(28), result.AsSpan(12, 16));
        AfterProtect?.Invoke(); return result;
    }
    internal override byte[] Unprotect(byte[] ciphertext)
    {
        var result = new byte[ciphertext.Length - 28]; using var aes = new AesGcm(key, 16);
        try { aes.Decrypt(ciphertext.AsSpan(0, 12), ciphertext.AsSpan(28), ciphertext.AsSpan(12, 16), result); AfterUnprotect?.Invoke(result); return result; }
        catch { CryptographicOperations.ZeroMemory(result); throw; }
    }
    public void Dispose() => CryptographicOperations.ZeroMemory(key);
}
