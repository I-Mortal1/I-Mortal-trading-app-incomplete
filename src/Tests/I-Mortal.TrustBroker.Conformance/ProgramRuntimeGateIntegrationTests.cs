using Microsoft.VisualStudio.TestTools.UnitTesting;
using IMortal.TrustBroker.Security;
using System.Reflection;
using System.Text.RegularExpressions;

namespace IMortal.TrustBroker.Conformance;

[TestClass]
public sealed class ProgramRuntimeGateIntegrationTests
{
    private static readonly string ProgramPath = ConformanceRepository.File("src", "Program.cs");

    private const string ExpectedF23ZSha256 =
        "6c131e570ca31ba2a6d2d4780dca535d537a9fe2198ffb072301110965ee0b37";

    [TestMethod]
    [DataRow("unrelated=value", true)]
    [DataRow("default=DENY", false)]
    [DataRow("default=ALLOW", false)]
    [DataRow(" default =ALLOW", false)]
    public void RequiredStartupSetting_RejectsDuplicateAndConflictingValues(string extra, bool expected)
    {
        var program = typeof(ProductionRuntimeGate).Assembly.GetType("IMortal.TrustBroker.Program", throwOnError: true)!;
        var check = program.GetMethod("HasExactRequiredSettings", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.IsNotNull(check);

        var required = new[] { "default=DENY", "fail_closed=true" };
        var lines = new[] { required[0], required[1], extra };
        Assert.AreEqual(expected, (bool)check.Invoke(null, new object[] { lines, required })!);
    }

    [TestMethod]
    public void Program_DetectionOutputUsesOneProviderObservation()
    {
        var source = File.ReadAllText(ProgramPath);

        Assert.AreEqual(1, Regex.Matches(source, @"\bprovider\.Detect\(\)").Count);
        Assert.IsFalse(source.Contains("provider.IsAvailable()", StringComparison.Ordinal));
        StringAssert.Contains(source, "provider_available={result.IsAvailable.");
    }

    [TestMethod]
    public void Program_InvokesProductionRuntimeGateWithPinnedF23Z()
    {
        var source = File.ReadAllText(ProgramPath);

        StringAssert.Contains(
            source,
            "ProductionRuntimeGate.Verify(");

        StringAssert.Contains(
            source,
            ExpectedF23ZSha256);

        StringAssert.Contains(
            source,
            "I_MORTAL_CROSS_PLATFORM_VALIDATION_GATE_V1.conf");
    }

    [TestMethod]
    public void Program_DoesNotTreatContractVerificationAsProductionAuthorization()
    {
        var source = File.ReadAllText(ProgramPath);

        StringAssert.Contains(
            source,
            "ContractVerified");

        StringAssert.Contains(
            source,
            "ProductionAuthorized");
    }

    [TestMethod]
    public void Program_DoesNotEnableProviderDispatch()
    {
        var source = File.ReadAllText(ProgramPath);

        Assert.IsFalse(
            source.Contains(
                "ProviderDispatchAllowed = true",
                StringComparison.Ordinal));

        Assert.IsFalse(
            source.Contains(
                "ProductionAuthorized = true",
                StringComparison.Ordinal));
    }
}
