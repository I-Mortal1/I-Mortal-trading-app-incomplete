using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace IMortal.TrustBroker.Conformance;

[TestClass]
public sealed class ProtectedOperationStructuralNonReachabilityTests
{
    private static readonly string SourceRoot = ConformanceRepository.File("src");

    private static readonly string TestRoot = ConformanceRepository.File("src", "Tests", "I-Mortal.TrustBroker.Conformance");

    private static readonly string ContractPath = ConformanceRepository.File("security-spec", "protected-operation-structural-non-reachability-v1.conf");

    private const string ContractSha256 =
        "3d96b3436e1b7434bcaf5eadf0870c0b2fd471135084331dffa1ccfd23fa5629";

    private static readonly string[] ProtectedOperationNames =
    [
        "EnrollAsync",
        "AuthorizeAsync",
        "AttestAsync",
        "SignAsync",
        "RevokeAsync"
    ];

    [TestMethod]
    public void FrozenContract_HashAndFailClosedSemanticsRemainExact()
    {
        Assert.IsTrue(File.Exists(ContractPath));

        byte[] bytes = File.ReadAllBytes(ContractPath);
        string hash = Convert.ToHexString(SHA256.HashData(bytes))
            .ToLowerInvariant();

        Assert.AreEqual(ContractSha256, hash);

        string text = File.ReadAllText(ContractPath);

        string[] required =
        [
            "status=FROZEN",
            "fail_closed=true",
            "structural_non_reachability_observed=true",
            "protected_provider_callers_outside_provider_definitions=0",
            "mutating_hardware_api_matches=0",
            "database_api_matches=0",
            "trust_operation_boundary_dispatch_callers=0",
            "startup_decision_protected_path_references=0",
            "provider_operation_implementations_are_disabled_stubs=true",
            "automatic_provider_dispatch_allowed=false",
            "automatic_hardware_mutation_allowed=false",
            "automatic_database_open_allowed=false",
            "production_authorized=false",
            "provider_dispatch_enabled=false",
            "live_trading_enabled=false"
        ];

        foreach (string requiredLine in required)
        {
            Assert.AreEqual(
                1,
                text.Split('\n')
                    .Count(line => line == requiredLine),
                requiredLine);
        }
    }

    [TestMethod]
    public void ProductionCallGraph_HasNoProtectedProviderCallers()
    {
        var sources = ProductionFiles().Select(path => (Path: path, Text: File.ReadAllText(path))).ToArray();
        foreach (var symbol in PlatformSymbols)
        {
            var options = new CSharpParseOptions(preprocessorSymbols: [symbol]);
            var trees = sources.Select(source => CSharpSyntaxTree.ParseText(
                source.Text, options, path: source.Path)).ToArray();
            CollectionAssert.AreEqual(Array.Empty<string>(), FindProtectedCallers(trees), symbol);
        }
    }

    private static readonly string[] PlatformSymbols =
        ["IMORTAL_WINDOWS", "IMORTAL_LINUX", "IMORTAL_ANDROID", "IMORTAL_IOS", "IMORTAL_MACOS"];

    [TestMethod]
    public void SemanticInspection_Rejects_Interface_Concrete_And_Conditional_Hardware_Calls()
    {
        var tree = CSharpSyntaxTree.ParseText("""
            namespace IMortal.TrustBroker.Providers {
                public interface ITrustProvider { void AuthorizeAsync(object value); }
                public class Concrete : ITrustProvider { public void AuthorizeAsync(object value) {} }
            }
            class RecordTrust { public void AuthorizeAsync(object value) {} }
            class Caller {
                void Run(IMortal.TrustBroker.Providers.ITrustProvider provider,
                         IMortal.TrustBroker.Providers.Concrete concrete, RecordTrust record) {
                    provider.AuthorizeAsync(null);
                    concrete.AuthorizeAsync(null);
                    provider?.AuthorizeAsync(null);
                    record.AuthorizeAsync(null);
                }
            }
            """, path: "synthetic.cs");
        CollectionAssert.AreEqual(new[] { "synthetic.cs", "synthetic.cs", "synthetic.cs" },
                                  FindProtectedCallers([tree]));
    }

    [TestMethod]
    public void SemanticInspection_Denies_Unresolved_Protected_Calls()
    {
        var tree = CSharpSyntaxTree.ParseText(
            "class Caller { void Run(Unknown receiver) { receiver.AuthorizeAsync(null); } }",
            path: "unresolved.cs");
        Assert.ThrowsExactly<AssertFailedException>(() => FindProtectedCallers([tree]));
    }

    [TestMethod]
    public void SemanticInspection_Rejects_Captured_Methods_In_Every_Platform_Branch()
    {
        foreach (var symbol in PlatformSymbols)
        {
            var source = """
                namespace IMortal.TrustBroker.Providers {
                    public interface ITrustProvider { void AuthorizeAsync(object value); }
                }
                class Caller {
                    void Run(IMortal.TrustBroker.Providers.ITrustProvider provider) {
                #if PLATFORM
                        System.Action<object> captured = provider.AuthorizeAsync;
                        captured(null);
                #endif
                    }
                }
                """.Replace("PLATFORM", symbol, StringComparison.Ordinal);
            var tree = CSharpSyntaxTree.ParseText(source,
                new CSharpParseOptions(preprocessorSymbols: [symbol]), path: "captured.cs");
            CollectionAssert.AreEqual(new[] { "captured.cs" }, FindProtectedCallers([tree]), symbol);
        }
    }

    private static string[] FindProtectedCallers(SyntaxTree[] trees)
    {
        // Resolve the receiver's type: unrelated protected-record authorization
        // must not be confused with an ITrustProvider hardware operation.
        var globals = CSharpSyntaxTree.ParseText("global using System; global using System.IO; " +
            "global using System.Linq; global using System.Collections.Generic; " +
            "global using System.Threading; global using System.Threading.Tasks;");
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
            .Split(Path.PathSeparator).Select(path => MetadataReference.CreateFromFile(path));
        var compilation = CSharpCompilation.Create("StructuralInspection", trees.Append(globals),
            references, new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        var callers = new List<string>();
        foreach (var tree in trees.Where(t => !IsProviderSource(t.FilePath)))
        {
            var model = compilation.GetSemanticModel(tree);
            // Simple names cover direct/conditional calls, unqualified calls
            // and method-group capture; invocation-only traversal misses delegates.
            foreach (var reference in tree.GetRoot().DescendantNodes().OfType<SimpleNameSyntax>())
            {
                var name = reference.Identifier.ValueText;
                if (!ProtectedOperationNames.Contains(name)) continue;
                var symbol = model.GetSymbolInfo(reference).Symbol as IMethodSymbol;
                Assert.IsNotNull(symbol, "Unresolved protected-operation call: " + tree.FilePath);
                if (symbol.ContainingType.ToDisplayString() == "IMortal.TrustBroker.Providers.ITrustProvider" ||
                    symbol.ContainingType.AllInterfaces.Any(i =>
                        i.ToDisplayString() == "IMortal.TrustBroker.Providers.ITrustProvider"))
                    callers.Add(tree.FilePath);
            }
        }

        return callers.ToArray();
    }

    [TestMethod]
    public void ProductionSource_HasNoMutatingHardwareApis()
    {
        Regex mutation = new(
            @"NCryptCreatePersistedKey|NCryptFinalizeKey|NCryptDeleteKey|" +
            @"NCryptSetProperty|SecKeyCreateRandomKey|CreatePersistedKey|DeleteKey",
            RegexOptions.CultureInvariant);

        string[] matches =
            ProductionFiles()
                .Where(path => mutation.IsMatch(File.ReadAllText(path)))
                .ToArray();

        CollectionAssert.AreEqual(
            Array.Empty<string>(),
            matches);
    }

    [TestMethod]
    public void ProductionSource_HasNoDatabaseApis()
    {
        Regex database = new(
            @"SqliteConnection|SQLiteConnection|SqlCipher|SQLCipher|" +
            @"authentication\.db|replay.*\.db",
            RegexOptions.CultureInvariant);

        string[] matches =
            ProductionFiles()
                .Where(path => database.IsMatch(File.ReadAllText(path)))
                .ToArray();

        CollectionAssert.AreEqual(
            Array.Empty<string>(),
            matches);
    }

    [TestMethod]
    public void TrustOperationBoundary_HasNoProductionDispatchCaller()
    {
        const string call =
            "TrustOperationBoundary.ValidateForDispatch(";

        string boundaryPath =
            Path.Combine(
                SourceRoot,
                "Providers",
                "TrustOperationBoundary.cs");

        string[] callers =
            ProductionFiles()
                .Where(path =>
                    !path.Equals(
                        boundaryPath,
                        StringComparison.OrdinalIgnoreCase))
                .Where(path =>
                    File.ReadAllText(path).Contains(
                        call,
                        StringComparison.Ordinal))
                .ToArray();

        CollectionAssert.AreEqual(
            Array.Empty<string>(),
            callers);
    }

    [TestMethod]
    public void StartupDecision_HasNoProtectedPathReference()
    {
        string path =
            Path.Combine(
                SourceRoot,
                "Security",
                "ProductionStartupDecision.cs");

        string text = File.ReadAllText(path);

        string[] forbidden =
        [
            "TrustProviderFactory",
            ".Detect(",
            ".EnrollAsync(",
            ".AuthorizeAsync(",
            ".AttestAsync(",
            ".SignAsync(",
            ".RevokeAsync(",
            "TrustOperationBoundary"
        ];

        foreach (string value in forbidden)
        {
            Assert.IsFalse(
                text.Contains(value, StringComparison.Ordinal),
                value);
        }
    }

    [TestMethod]
    public void ConcreteProviders_RemainFailClosedForAllProtectedOperations()
    {
        AssertProviderDisabled(
            Path.Combine(
                SourceRoot,
                "Providers",
                "Windows",
                "WindowsTpmProvider.cs"),
            "TPM_OPERATION_DISABLED");

        AssertProviderDisabled(
            Path.Combine(
                SourceRoot,
                "Providers",
                "Linux",
                "LinuxTpmProvider.cs"),
            "TPM_OPERATION_DISABLED");

        AssertProviderDisabled(
            Path.Combine(
                SourceRoot,
                "Providers",
                "MacOS",
                "MacOsSecureEnclaveProvider.cs"),
            "SECURE_ENCLAVE_OPERATION_DISABLED");

        AssertProviderDisabled(
            Path.Combine(
                SourceRoot,
                "Providers",
                "IOS",
                "IosSecureEnclaveProvider.cs"),
            "IOS_SECURE_ENCLAVE_OPERATION_DISABLED");

        AssertProviderDisabled(
            Path.Combine(
                SourceRoot,
                "Providers",
                "Android",
                "AndroidKeystoreProvider.cs"),
            "ANDROID_KEYSTORE_OPERATION_DISABLED");
    }

    private static void AssertProviderDisabled(
        string path,
        string disabledCode)
    {
        Assert.IsTrue(File.Exists(path), path);

        string text = File.ReadAllText(path);

        int disabledCount =
            Regex.Matches(
                text,
                Regex.Escape(disabledCode),
                RegexOptions.CultureInvariant)
            .Count;

        Assert.AreEqual(
            ProtectedOperationNames.Length,
            disabledCount,
            path);
    }

    private static string[] ProductionFiles()
    {
        return Directory
            .EnumerateFiles(
                SourceRoot,
                "*.cs",
                SearchOption.AllDirectories)
            .Where(path =>
                !path.StartsWith(
                    TestRoot + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase))
            .Where(path =>
                !path.Contains(
                    $"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}",
                    StringComparison.OrdinalIgnoreCase))
            .Where(path =>
                !path.Contains(
                    $"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}",
                    StringComparison.OrdinalIgnoreCase))
            .OrderBy(
                path => path,
                StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static bool IsProviderSource(string path)
    {
        string providerRoot =
            Path.Combine(SourceRoot, "Providers") +
            Path.DirectorySeparatorChar;

        return path.StartsWith(
            providerRoot,
            StringComparison.OrdinalIgnoreCase);
    }
}
