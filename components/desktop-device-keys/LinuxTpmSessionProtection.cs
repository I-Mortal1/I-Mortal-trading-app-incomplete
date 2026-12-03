using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace IMortal.DeviceKeys;

/// <summary>Use only after independently verified enrollment of a distinct storage
/// child under the approved TPM parent. No SRK, owner or signing key is created.
/// TPMT_PUBLIC bytes, including authorization policy, must come from that enrollment.
/// Call off the UI thread. No plaintext secret is written to a file or argument.</summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxTpmSessionProtection
{
    private readonly byte[] area, name, context;
    private readonly RSAParameters parameters;
    public LinuxTpmSessionProtection(Guid registrationId, byte[] approvedPublicArea)
    {
        if (registrationId == Guid.Empty) throw new ArgumentException("Registration required.");
        area = approvedPublicArea.ToArray();
        parameters = ParsePublicArea(area);
        name = new byte[] { 0, 11 }.Concat(SHA256.HashData(area)).ToArray();
        context = Encoding.ASCII.GetBytes($"I-Mortal.Session.Storage.{registrationId:D}");
    }
    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        DeviceRecordAccessAdmission.RequireAccepted();
        RequireHardware();
        using var rsa = RSA.Create(); rsa.ImportParameters(parameters);
        return SessionProtectionEnvelope.Protect(rsa, context, plaintext);
    }
    public byte[] Unprotect(ReadOnlySpan<byte> envelope, string enrolledKeyContext, string satisfiedPolicySession)
    {
        DeviceRecordAccessAdmission.RequireAccepted();
        RequireHardware();
        var key = RequirePrivateFile(enrolledKeyContext);
        var policy = RequirePrivateFile(satisfiedPolicySession);
        var observed = Run("tpm2_readpublic", ["-c", key, "-n", "/dev/stdout"], [], 34);
        if (!CryptographicOperations.FixedTimeEquals(name, observed))
            throw new CryptographicException("Enrolled TPM storage identity mismatch.");
        return SessionProtectionEnvelope.UnprotectWithWrappedKey(context, envelope, wrapped =>
            Run("tpm2_rsadecrypt", ["-c", key, "-p", "session:" + policy, "-s", "oaep", "-o", "/dev/stdout"], wrapped, 32));
    }
    // Strict TPMT_PUBLIC: RSA2048/OAEP-SHA256, generated fixed TPM/parent child,
    // decrypt only, policy-only authorization. Reject restricted/signing/auth-value keys.
    internal static RSAParameters ParsePublicArea(ReadOnlySpan<byte> publicArea)
    {
        var p = publicArea.ToArray(); var i = 0;
        ushort U16() { if (i + 2 > p.Length) throw new CryptographicException(); var v = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(i, 2)); i += 2; return v; }
        uint U32() { if (i + 4 > p.Length) throw new CryptographicException(); var v = BinaryPrimitives.ReadUInt32BigEndian(p.AsSpan(i, 4)); i += 4; return v; }
        byte[] Bytes(int length) { if (i + length > p.Length) throw new CryptographicException(); var v = p.AsSpan(i, length).ToArray(); i += length; return v; }
        if (p.Length > 512 || U16() != 1 || U16() != 11 || U32() != 0x200b2 || U16() != 32)
            throw new CryptographicException("TPM storage policy mismatch.");
        if (Bytes(32).All(b => b == 0) || U16() != 0x10 || U16() != 0x17 || U16() != 11 || U16() != 2048)
            throw new CryptographicException("TPM storage algorithm mismatch.");
        var exponent = U32();
        if ((exponent != 0 && exponent != 65537) || U16() != 256) throw new CryptographicException();
        var modulus = Bytes(256);
        if (i != p.Length || (modulus[0] & 128) == 0 || (modulus[^1] & 1) == 0) throw new CryptographicException();
        return new RSAParameters { Modulus = modulus, Exponent = [1, 0, 1] };
    }
    private static void RequireHardware()
    {
        if (!OperatingSystem.IsLinux() || !File.Exists("/dev/tpmrm0"))
            throw new PlatformNotSupportedException("Local TPM resource manager required.");
    }
    [DllImport("libc")] private static extern uint geteuid();
    private static string RequirePrivateFile(string value)
    {
        if (!Path.IsPathFullyQualified(value)) throw new CryptographicException("Absolute protected path required.");
        var file = Path.GetFullPath(value);
        if (!File.Exists(file)) throw new CryptographicException("Protected context unavailable.");
        var forbidden = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        foreach (var path in new[] { file, Path.GetDirectoryName(file)! })
        {
            if ((File.GetUnixFileMode(path) & forbidden) != 0) throw new CryptographicException("Private context required.");
            using var stat = new Process { StartInfo = new ProcessStartInfo("/usr/bin/stat") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true } };
            stat.StartInfo.ArgumentList.Add("--format=%u"); stat.StartInfo.ArgumentList.Add("--"); stat.StartInfo.ArgumentList.Add(path);
            stat.Start(); var owner = stat.StandardOutput.ReadToEnd(); stat.WaitForExit();
            if (stat.ExitCode != 0 || owner.Trim() != geteuid().ToString()) throw new CryptographicException("Context ownership mismatch.");
        }
        for (var path = file; path is not null; path = Path.GetDirectoryName(path))
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new CryptographicException("Linked context denied.");
            if (path == Path.GetPathRoot(path)) break;
        }
        return file;
    }
    private static byte[] Run(string tool, string[] arguments, byte[] input, int expected)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var start = new ProcessStartInfo("/usr/bin/" + tool) { UseShellExecute = false,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-T", "device:/dev/tpmrm0", "-Q" }.Concat(arguments)) start.ArgumentList.Add(arg);
        // Prevent environment variables from selecting simulator transports or tool plugins.
        start.Environment.Clear(); start.Environment["PATH"] = "/usr/bin:/bin";
        using var process = Process.Start(start) ?? throw new CryptographicException("TPM tool unavailable.");
        var output = new byte[expected];
        try
        {
            async Task Execute()
            {
                var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
                var write = process.StandardInput.BaseStream.WriteAsync(input, timeout.Token).AsTask();
                await write; process.StandardInput.Close();
                await process.StandardOutput.BaseStream.ReadExactlyAsync(output, timeout.Token);
                var extra = new byte[1];
                if (await process.StandardOutput.BaseStream.ReadAsync(extra, timeout.Token) != 0) throw new CryptographicException();
                await process.WaitForExitAsync(timeout.Token); await errors;
                if (process.ExitCode != 0) throw new CryptographicException();
            }
            Execute().GetAwaiter().GetResult(); return output;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(output);
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            throw new CryptographicException("Authorized TPM storage operation unavailable.");
        }
    }
}
