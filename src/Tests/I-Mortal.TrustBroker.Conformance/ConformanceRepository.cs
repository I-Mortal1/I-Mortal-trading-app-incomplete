using System.Runtime.CompilerServices;

namespace IMortal.TrustBroker.Conformance;

// Test-only source location. Never changes production policy lookup or trust.
internal static class ConformanceRepository
{
    private static readonly string Root = Locate();

    private static string Locate([CallerFilePath] string source = "")
    {
        var root = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(source)!, "..", "..", ".."));
        if (!System.IO.File.Exists(Path.Combine(root, "src", "I-Mortal.TrustBroker.csproj")) ||
            !Directory.Exists(Path.Combine(root, "security-spec")))
            throw new InvalidOperationException("CONFORMANCE_SOURCE_ROOT_REQUIRED");
        return root;
    }

    public static string File(params string[] parts) => Path.Combine([Root, .. parts]);
}
