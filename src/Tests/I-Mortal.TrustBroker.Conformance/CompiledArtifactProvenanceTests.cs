using System.Security.Cryptography;
using IMortal.TrustBroker.Providers;

namespace IMortal.TrustBroker.Conformance;

// An opt-in release software check, never a source-based deployment approval.
[TestClass]
public sealed class CompiledArtifactProvenanceTests
{
    [TestMethod]
    public void Loaded_Core_Is_The_Explicit_Exact_Hash_Candidate()
    {
        var expectedHash = Environment.GetEnvironmentVariable("IMORTAL_CORE_TEST_SHA256");
        var expectedDirectory = Environment.GetEnvironmentVariable("IMORTAL_CORE_TEST_DIRECTORY");
        if (string.IsNullOrEmpty(expectedHash) || string.IsNullOrEmpty(expectedDirectory))
        {
            Assert.Inconclusive("Explicit software artifact provenance settings required.");
            return;
        }
        Assert.IsTrue(Path.IsPathFullyQualified(expectedDirectory));
        var location = typeof(TrustOperationBoundary).Assembly.Location;
        Assert.AreEqual(Path.GetFullPath(Path.Combine(expectedDirectory, "I-Mortal.TrustBroker.dll")),
                        Path.GetFullPath(location));
        var actualHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(location))).ToLowerInvariant();
        Assert.AreEqual(expectedHash, actualHash);
    }
}
