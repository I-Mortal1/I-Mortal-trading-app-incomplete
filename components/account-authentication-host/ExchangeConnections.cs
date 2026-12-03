using System.Text.Json;

public sealed record ExchangeProfile(string Id, string Name, string Category, string Adapter,
    string[] Networks, string[] CredentialFields, string Docs, string Note, string[] Requirements,
    string ConnectionStatus, bool CanConnect, bool CanTrade);
public sealed record ExchangeCatalogDocument(int Version, ExchangeProfile[] Providers);
public sealed record ExchangeSetupRequest(string ExchangeId, string Network);
public sealed record ExchangeConnectionPlan(string ExchangeId, string Name, string Category,
    string Adapter, string Network, string Status, bool CanConnect, bool CanTrade,
    bool OwnerKeyExportAllowed, bool WithdrawalPermissionAllowed, string[] Requirements);

// Server owns this allowlist. A QR code or request never selects an HTTP endpoint,
// vault path, signing key, or authority grant. Profiles describe onboarding only.
public sealed class ExchangeConnections
{
    public const string ProtectedEgressRequirement =
        "Independently verified TEE egress is required before provider access or credential enrollment.";

    private readonly IReadOnlyDictionary<string, ExchangeProfile> profiles;
    public ExchangeConnections(string catalogPath)
    {
        var catalog = JsonSerializer.Deserialize<ExchangeCatalogDocument>(File.ReadAllText(catalogPath),
            new JsonSerializerOptions(JsonSerializerDefaults.Web))
            ?? throw new InvalidOperationException("Missing exchange catalog.");
        if (catalog.Version != 1 || catalog.Providers.Length == 0)
            throw new InvalidOperationException("Invalid exchange catalog.");
        foreach (var profile in catalog.Providers)
        {
            if (string.IsNullOrWhiteSpace(profile.Id) || profile.Category is not ("cex" or "dex") ||
                profile.Networks.Length == 0 || profile.Requirements.Length == 0 ||
                profile.CanConnect || profile.CanTrade || profile.ConnectionStatus != "not-configured" ||
                !Uri.TryCreate(profile.Docs, UriKind.Absolute, out var docs) || docs.Scheme != "https")
                throw new InvalidOperationException("Invalid or prematurely enabled exchange profile.");
        }
        profiles = catalog.Providers.ToDictionary(x => x.Id, StringComparer.Ordinal);
    }

    public ExchangeConnectionPlan? Prepare(ExchangeSetupRequest request)
    {
        if (request.ExchangeId is null || request.Network is null ||
            !profiles.TryGetValue(request.ExchangeId, out var profile) ||
            !profile.Networks.Contains(request.Network, StringComparer.Ordinal)) return null;
        return new(profile.Id, profile.Name, profile.Category, profile.Adapter, request.Network,
            "prerequisites-missing", false, false, false, false,
            [ProtectedEgressRequirement, .. profile.Requirements]);
    }
}
