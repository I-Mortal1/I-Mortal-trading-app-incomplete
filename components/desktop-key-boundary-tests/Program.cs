using IMortal.DeviceKeys;
using System.Reflection;
using System.Security.Cryptography;

var checks = 0;
if (OperatingSystem.IsWindows())
{
    var invalidIdentityDenied = false;
    try { _ = new WindowsTpmRegistrationKey(Guid.Empty); }
    catch (ArgumentException) { invalidIdentityDenied = true; }
    if (!invalidIdentityDenied) throw new Exception("EMPTY_IDENTITY_ACCEPTED");
    checks++;
    invalidIdentityDenied = false;
    try { _ = new WindowsTpmSessionProtection(Guid.Empty); }
    catch (ArgumentException) { invalidIdentityDenied = true; }
    if (!invalidIdentityDenied) throw new Exception("EMPTY_STORAGE_IDENTITY_ACCEPTED");
    checks++;
    var key = new WindowsTpmRegistrationKey(Guid.NewGuid());
    foreach (var size in new[] { 0, 16385 })
    {
        var denied = false;
        try { key.ProvePossession(new byte[size]); }
        catch (InvalidOperationException error) when (error.Message == "ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN") { denied = true; }
        if (!denied) throw new Exception("ORIGINAL_KEY_SIGNING_NOT_RETIRED");
        checks++;
    }
}
else if (OperatingSystem.IsLinux())
{
    var directory = Path.Combine(Path.GetTempPath(), "imortal-boundary-" + Guid.NewGuid().ToString("N"));
    var invalidIdentityDenied = false;
    try { _ = new LinuxTpmRegistrationKey(directory, Guid.Empty); }
    catch (ArgumentException) { invalidIdentityDenied = true; }
    if (!invalidIdentityDenied || Directory.Exists(directory)) throw new Exception("EMPTY_IDENTITY_ACCEPTED");
    checks++;
    invalidIdentityDenied = false;
    try { _ = new LinuxTpmSessionProtection(Guid.Empty, []); }
    catch (ArgumentException) { invalidIdentityDenied = true; }
    if (!invalidIdentityDenied) throw new Exception("EMPTY_STORAGE_IDENTITY_ACCEPTED");
    checks++;
    // Constructing the adapter must not create local state or perform hardware operations.
    var key = new LinuxTpmRegistrationKey(directory, Guid.NewGuid());
    foreach (var challenge in new byte[]?[] { null, [], new byte[16385] })
    {
        var denied = false;
        try { await key.ProvePossessionAsync(challenge!, "unused-parent", [], "unused-parent-session", "unused-sign-session"); }
        catch (InvalidOperationException error) when (error.Message == "ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN") { denied = true; }
        if (!denied || Directory.Exists(directory)) throw new Exception("ORIGINAL_KEY_SIGNING_REJECTION_FAILED");
        checks++;
    }
    // Deliberately exercise rejection of an unsupported platform, not CNG use.
#pragma warning disable CA1416
    var unsupportedStorageDenied = false;
    try { _ = new WindowsTpmSessionProtection(Guid.Empty); }
    catch (PlatformNotSupportedException) { unsupportedStorageDenied = true; }
    if (!unsupportedStorageDenied) throw new Exception("UNSUPPORTED_STORAGE_PLATFORM_ACCEPTED");
    checks++;
    invalidIdentityDenied = false;
    try { _ = new WindowsTpmRegistrationKey(Guid.Empty); }
    catch (ArgumentException) { invalidIdentityDenied = true; }
    if (!invalidIdentityDenied) throw new Exception("EMPTY_IDENTITY_ACCEPTED");
    checks++;
    var windows = new WindowsTpmRegistrationKey(Guid.NewGuid());
    foreach (var size in new[] { 0, 16385 })
    {
        var denied = false;
        try { windows.ProvePossession(new byte[size]); }
        catch (InvalidOperationException error) when (error.Message == "ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN") { denied = true; }
        if (!denied) throw new Exception("ORIGINAL_KEY_SIGNING_NOT_RETIRED");
        checks++;
    }
    foreach (var size in new[] { 1, 16384 })
    {
        var denied = false;
        try { windows.ProvePossession(new byte[size]); }
        catch (InvalidOperationException error) when (error.Message == "ORIGINAL_REGISTRATION_KEY_SIGNING_FORBIDDEN") { denied = true; }
        if (!denied) throw new Exception("ORIGINAL_KEY_SIGNING_NOT_RETIRED");
        checks++;
    }
#pragma warning restore CA1416
}
else throw new PlatformNotSupportedException("This software harness requires Windows or Linux.");
// Execute the actual predicate by its unique metadata signature so the private
// method remains obfuscated. These are synthetic values, never a CNG key handle.
#pragma warning disable CA1416
var shape = new[] { typeof(CngProvider), typeof(CngAlgorithm), typeof(CngExportPolicies),
                    typeof(int), typeof(CngKeyUsages), typeof(bool) };
var policy = typeof(WindowsTpmRegistrationKey).GetMethods(BindingFlags.NonPublic | BindingFlags.Static)
    .Single(m => m.ReturnType == typeof(bool) && m.GetParameters().Select(p => p.ParameterType).SequenceEqual(shape));
object?[] approved = [CngProvider.MicrosoftPlatformCryptoProvider, CngAlgorithm.ECDsaP256,
    CngExportPolicies.None, 256, CngKeyUsages.Signing, false];
if (policy.Invoke(null, approved) is not true) throw new Exception("APPROVED_METADATA_DENIED");
checks++;
foreach (var (index, value) in new (int, object?)[] {
    (0, null), (1, null),
    (0, CngProvider.MicrosoftSoftwareKeyStorageProvider), (1, CngAlgorithm.ECDsaP384),
    (2, CngExportPolicies.AllowExport), (2, CngExportPolicies.AllowPlaintextExport),
    (3, 384), (4, CngKeyUsages.None), (4, CngKeyUsages.Decryption),
    (4, CngKeyUsages.AllUsages), (5, true) })
{
    var changed = approved.ToArray(); changed[index] = value;
    if (policy.Invoke(null, changed) is not false) throw new Exception("UNAPPROVED_METADATA_ACCEPTED");
    checks++;
}
#pragma warning restore CA1416
// Exercise the production snapshot helper without TPM access, including after renaming.
#pragma warning disable CA1416
var snapshot = typeof(LinuxTpmRegistrationKey).GetMethods(BindingFlags.NonPublic | BindingFlags.Static)
    .Single(m => m.ReturnType == typeof(byte[]) &&
        m.GetParameters().Select(p => p.ParameterType).SequenceEqual(new[] { typeof(byte[]) }));
#pragma warning restore CA1416
var original = new byte[] { 1, 2, 3 };
var captured = (byte[])snapshot.Invoke(null, new object[] { original })!;
original[0] = 9;
if (ReferenceEquals(original, captured) || !captured.SequenceEqual(new byte[] { 1, 2, 3 }))
    throw new Exception("REQUEST_SNAPSHOT_ALIASES_CALLER");
checks++;
// Synthetic AES envelope; the unwrap callback never accesses real hardware.
var envelopeShape = new[] { typeof(ReadOnlySpan<byte>), typeof(ReadOnlySpan<byte>), typeof(Func<byte[], byte[]>) };
var unwrapMethod = typeof(PublicDeviceIdentity).Assembly.GetTypes()
    .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.NonPublic))
    .Single(m => m.ReturnType == typeof(byte[]) && m.GetParameters().Select(p => p.ParameterType).SequenceEqual(envelopeShape));
var decrypt = unwrapMethod.CreateDelegate<EnvelopeReader>();
var secret = RandomNumberGenerator.GetBytes(32);
var identity = new byte[] { 4, 5, 6 };
var message = new byte[] { 7, 8, 9 };
var envelope = new byte[292 + message.Length];
"IMSS001\0"u8.CopyTo(envelope);
RandomNumberGenerator.Fill(envelope.AsSpan(264, 12));
var aad = identity.Concat(envelope.AsSpan(0, 276).ToArray()).ToArray();
using (var aes = new AesGcm(secret, 16))
    aes.Encrypt(envelope.AsSpan(264, 12), message, envelope.AsSpan(292), envelope.AsSpan(276, 16), aad);
try
{
    var restored = decrypt(identity, envelope, wrapped => {
        envelope[292] ^= 1; // Simulate caller mutation during hardware unwrap.
        identity[0] ^= 1;
        return secret.ToArray();
    });
    if (!restored.SequenceEqual(message)) throw new Exception("ENVELOPE_HANDOFF_CHANGED");
    CryptographicOperations.ZeroMemory(restored);
    checks++;
    // Restore the caller inputs used by the mutation regression.
    envelope[292] ^= 1;
    identity[0] ^= 1;
    byte[]? handedOff = null;
    restored = decrypt(identity, envelope, _ => handedOff = secret.ToArray());
    if (!restored.SequenceEqual(message) || handedOff is null || handedOff.Any(b => b != 0))
        throw new Exception("SUCCESS_SECRET_NOT_CLEARED");
    CryptographicOperations.ZeroMemory(restored);
    checks++;
    var tampered = envelope.ToArray(); tampered[^1] ^= 1;
    var rejected = false;
    try { _ = decrypt(identity, tampered, _ => handedOff = secret.ToArray()); }
    catch (CryptographicException) { rejected = true; }
    if (!rejected || handedOff is null || handedOff.Any(b => b != 0))
        throw new Exception("FAILED_SECRET_NOT_CLEARED");
    checks++;
    foreach (var size in new[] { 0, 1, 31, 33, 64 })
    {
        handedOff = Enumerable.Repeat((byte)91, size).ToArray();
        rejected = false;
        try { _ = decrypt(identity, envelope, _ => handedOff); }
        catch (CryptographicException) { rejected = true; }
        if (!rejected || handedOff.Any(b => b != 0)) throw new Exception("INVALID_SECRET_NOT_CLEARED");
        checks++;
    }
    rejected = false;
    try { _ = decrypt(identity, envelope, _ => throw new OperationCanceledException("synthetic cancellation")); }
    catch (CryptographicException e) { rejected = e.Message == "Storage envelope unavailable." && e.InnerException is null; }
    if (!rejected) throw new Exception("UNWRAP_FAILURE_NOT_REDACTED");
    checks++;
    foreach (var invalid in new[] { new byte[292], new byte[16677], new byte[293] })
    {
        var unwrapped = false;
        rejected = false;
        try { _ = decrypt(identity, invalid, _ => { unwrapped = true; return secret.ToArray(); }); }
        catch (CryptographicException) { rejected = true; }
        if (!rejected || unwrapped) throw new Exception("INVALID_RECORD_REACHED_UNWRAP");
        checks++;
    }
}
finally { CryptographicOperations.ZeroMemory(secret); }
Console.WriteLine($"Passed {checks} device-key input/metadata policy checks; no key creation or signing was invoked.");

delegate byte[] EnvelopeReader(ReadOnlySpan<byte> context, ReadOnlySpan<byte> envelope, Func<byte[], byte[]> unwrap);
