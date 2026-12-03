using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using IMortal.TrustBroker.Security;

namespace IMortal.TrustBroker;

internal static class Program
{
    private static readonly bool ProductionAuthorized = false;

    private const string RootPath = @"C:\ProgramData\I-Mortal\TrustBroker";
    private const string ProductionGateContractPath =
        RootPath + @"\security-spec\I_MORTAL_CROSS_PLATFORM_VALIDATION_GATE_V1.conf";

    private const string ProductionGateContractSha256 =
        "6c131e570ca31ba2a6d2d4780dca535d537a9fe2198ffb072301110965ee0b37";
    private const string PolicyPath = RootPath + @"\broker-policy-v1.conf";
    private const string PolicyIntegrityPath = PolicyPath + ".sha256";
    private const string RequestContractPath = RootPath + @"\request-contract-v1.conf";
    private const string RequestContractIntegrityPath = RequestContractPath + ".sha256";

    public static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--detect")
            return RunDetection();

        if (!TryReadVerifiedDocument(PolicyPath, PolicyIntegrityPath, out var policy))
            return 78;

        if (!VerifyPolicySemantics(policy))
            return 79;

        if (!VerifyRequestContract())
            return 80;

        var productionGate = IMortal.TrustBroker.Security.ProductionRuntimeGate.Verify(
            ProductionGateContractPath,
            ProductionGateContractSha256);

        if (!productionGate.ContractVerified)
            return 82;

        if (productionGate.ProductionAuthorized && !ProductionAuthorized)
            return 83;

        if (productionGate.ProviderDispatchAllowed)
            return 84;

        if (!ProductionAuthorized)
            return 77;

        return 1;
    }

    private static bool TryReadVerifiedDocument(string path, string integrityPath, out byte[] document)
    {
        document = [];
        try
        {
            using var digestReader = new StreamReader(new MemoryStream(BoundedDocumentSnapshot.Read(integrityPath, 4096)));
            var fields = digestReader.ReadToEnd().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length == 0 || fields[0].Length != 64 || !fields[0].All(Uri.IsHexDigit))
                return false;

            var snapshot = BoundedDocumentSnapshot.Read(path, 65536);
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(snapshot), Convert.FromHexString(fields[0])))
                return false;

            document = snapshot;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool VerifyPolicySemantics(byte[] document)
    {
        try
        {
            var policy = BoundedDocumentSnapshot.Lines(document);

            var required = new[]
            {
                "default_access=DENY",
                "fail_closed=true",
                "tpm_required=true",
                "verified_user_authorization_required=true",
                "explicit_operation_scope_required=true",
                "capability_replay_allowed=false",
                "raw_master_key_export_allowed=false",
                "raw_private_key_export_allowed=false",
                "wsl_direct_tpm_authority=false",
                "i_mortal_direct_tpm_authority=false",
                "ai_direct_tpm_authority=false",
                "production_authorized=false"
            };

            return HasExactRequiredSettings(policy, required);
        }
        catch
        {
            return false;
        }
    }

    private static bool VerifyRequestContract()
    {
        try
        {
            if (!TryReadVerifiedDocument(RequestContractPath, RequestContractIntegrityPath, out var document))
                return false;

            var contract = BoundedDocumentSnapshot.Lines(document);

            var required = new[]
            {
                "contract=I-MORTAL-BYOTR-REQUEST-V1",
                "default=DENY",
                "fail_closed=true",
                "production_authorized=false",
                "request_id_required=true",
                "operation_required=true",
                "device_identity_required=true",
                "nonce_required=true",
                "expiration_required=true",
                "policy_version_required=true",
                "authorization_state_required=true",
                "request_id_unique_required=true",
                "nonce_unique_required=true",
                "expired_request_allowed=false",
                "replayed_request_allowed=false",
                "operation_binding_required=true",
                "device_binding_required=true",
                "policy_binding_required=true",
                "authorization_state_verified_required=true",
                "authorization_scope_exact_match_required=true",
                "request_scope_escalation_allowed=false",
                "arbitrary_operation_allowed=false",
                "operation_raw_tpm_command_allowed=false",
                "master_key_output_allowed=false",
                "private_key_output_allowed=false",
                "credential_output_allowed=false",
                "secret_output_allowed=false",
                "protected_source_output_allowed=false",
                "ai_readable_secret_output_allowed=false",
                "response_minimization_required=true",
                "protected_material_in_response_allowed=false",
                "protected_material_in_error_allowed=false",
                "protected_material_in_log_allowed=false"
            };

            return HasExactRequiredSettings(contract, required);
        }
        catch
        {
            return false;
        }
    }
    private static bool HasExactRequiredSettings(string[] lines, string[] required)
    {
        var expected = required.ToDictionary(line => line.Split('=', 2)[0], StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in lines)
        {
            var separator = line.IndexOf('=');
            if (separator < 1)
                continue;

            var key = line[..separator].Trim();
            if (expected.TryGetValue(key, out var requiredLine) && (line != requiredLine || !seen.Add(key)))
                return false;
        }
        return seen.Count == expected.Count;
    }

    private static int RunDetection()
    {
        try
        {
            var provider = Providers.TrustProviderFactory.Create();
            var result = provider.Detect();

            Console.WriteLine($"provider_id={result.ProviderId}");
            Console.WriteLine($"provider_available={result.IsAvailable.ToString().ToLowerInvariant()}");
            Console.WriteLine($"hardware_detected={(result.State >= Providers.TrustProviderState.HardwareDetected).ToString().ToLowerInvariant()}");
            Console.WriteLine($"hardware_ready={(result.State >= Providers.TrustProviderState.HardwareReady).ToString().ToLowerInvariant()}");
            Console.WriteLine($"hardware_backed={result.HardwareBacked.ToString().ToLowerInvariant()}");
            Console.WriteLine($"non_exportable_keys_supported={result.NonExportableKeysSupported.ToString().ToLowerInvariant()}");

            return 0;
        }
        catch
        {
            return 81;
        }
    }
}
