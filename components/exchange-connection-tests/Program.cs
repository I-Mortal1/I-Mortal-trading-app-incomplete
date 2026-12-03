using System.Text.Json;
var path = Path.Combine(Directory.GetCurrentDirectory(), "components/account-authentication-host/wwwroot/exchange-catalog.json");
var catalog = JsonSerializer.Deserialize<ExchangeCatalogDocument>(File.ReadAllText(path), new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
var service = new ExchangeConnections(path);
var checks = 0;
void Check(bool condition) { if (!condition) throw new Exception("Exchange invariant failed."); checks++; }
Check(catalog.Providers.Count(x => x.Category == "cex") == 9);
Check(catalog.Providers.Count(x => x.Category == "dex") == 7);
foreach (var profile in catalog.Providers)
{
    foreach (var network in profile.Networks)
    {
        var plan = service.Prepare(new(profile.Id, network));
        Check(plan is not null && plan.ExchangeId == profile.Id && plan.Network == network);
        Check(!plan!.CanConnect && !plan.CanTrade && !plan.OwnerKeyExportAllowed && !plan.WithdrawalPermissionAllowed);
        Check(plan.Requirements[0] == ExchangeConnections.ProtectedEgressRequirement);
        plan.Requirements[0] = "tampered";
        Check(service.Prepare(new(profile.Id, network))!.Requirements[0] != "tampered");
    }
    Check(service.Prepare(new(profile.Id, "unknown-network")) is null);
}
Check(service.Prepare(new("https://evil.example", "Exchange account")) is null);
Check(service.Prepare(new("BINANCE", "Exchange account")) is null);
Check(service.Prepare(new(null!, "Exchange account")) is null);
Check(service.Prepare(new("binance", null!)) is null);
foreach (var field in new[] { "connect", "trade" })
{
    var temporary = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json");
    try
    {
        var profile = catalog.Providers[0] with { CanConnect = field == "connect", CanTrade = field == "trade" };
        File.WriteAllText(temporary, JsonSerializer.Serialize(new ExchangeCatalogDocument(1, [profile])));
        var rejected = false;
        try { _ = new ExchangeConnections(temporary); } catch (InvalidOperationException) { rejected = true; }
        Check(rejected);
    }
    finally { File.Delete(temporary); }
}
Console.WriteLine($"Passed {checks} exchange setup security checks.");
