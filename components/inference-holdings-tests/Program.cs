using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
var root = Path.Combine(Path.GetTempPath(), "imortal-inference-" + Guid.NewGuid().ToString("N"));
var key = RandomNumberGenerator.GetBytes(32);
int checks = 0;
void Check(bool value) { if (!value) throw new Exception("Inference invariant failed."); checks++; }
void Throws<T>(Action action) where T : Exception { try { action(); } catch (T) { checks++; return; } throw new Exception("Expected " + typeof(T).Name); }
var registration = new InferenceRegistration(Guid.NewGuid().ToString("D"), "BTC market analysis", "BTC/USD", "agent-forecast-v1", "Private analysis payload 12345", 5, true);
string holdingId, listingId;
try
{
    using (var store = new InferenceHoldings(root, key))
    {
        Throws<IOException>(() => { using var second = new InferenceHoldings(root, key); });
        var holding = store.Register("account-a", registration); holdingId = holding.Id;
        Check(holding.ContentSha256 == Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(registration.Analysis))));
        Check(store.Register("account-a", registration).Id == holding.Id);
        Check(store.Summary("account-a").Ledger.Length == 1);
        Throws<InvalidOperationException>(() => store.Register("account-a", registration with { Title = "changed" }));
        Throws<InvalidOperationException>(() => store.Register("account-a", registration with { RequestId = Guid.NewGuid().ToString("D") }));
        Throws<ArgumentException>(() => store.Register("account-a", registration with { RightsConfirmed = false }));
        Throws<ArgumentException>(() => store.Register("account-a", registration with { Licenses = 0 }));
        Throws<ArgumentException>(() => store.Register("account-a", registration with { Analysis = new string('x', 4097) }));
        Check(store.Summary("account-b").Holdings.Length == 0);
        Throws<KeyNotFoundException>(() => store.Read("account-b", holding.Id));
        var request = new InferenceListingRequest(Guid.NewGuid().ToString("D"), holding.Id, 3, "12.50");
        var listing = store.CreateListing("account-a", request); listingId = listing.Id;
        Check(store.CreateListing("account-a", request).Id == listing.Id);
        var summary = store.Summary("account-a");
        Check(summary.AvailableLicenses == 2 && summary.ReservedLicenses == 3 && summary.SoldLicenses == 0 && summary.SettledRevenueUsd == 0m && !summary.MarketplaceConnected);
        Throws<InvalidOperationException>(() => store.CreateListing("account-a", request with { RequestId = Guid.NewGuid().ToString("D"), Licenses = 3 }));
        Throws<ArgumentException>(() => store.CreateListing("account-a", request with { UnitPriceUsd = "1.001" }));
        Throws<KeyNotFoundException>(() => store.CreateListing("account-b", request));
        var cancel = new InferenceCancelRequest(Guid.NewGuid().ToString("D"), listing.Id);
        store.CancelListing("account-a", cancel); store.CancelListing("account-a", cancel);
        Check(store.Summary("account-a").AvailableLicenses == 5);
        Check(store.Summary("account-a").Ledger.Length == 3);
        Throws<KeyNotFoundException>(() => store.CancelListing("account-b", cancel));
        Check(!File.ReadAllText(Directory.GetFiles(root, "*.enc").Single()).Contains(registration.Analysis));
        var policy = new InferenceMarketRequest(Guid.NewGuid().ToString("D"), ["surplus", "morpheus"], true, true, "2.50", true);
        var saved = store.ConfigureMarkets("account-a", policy);
        Check(saved.Providers.SequenceEqual(new[] { "morpheus", "surplus" }));
        Check(JsonSerializer.Serialize(store.ConfigureMarkets("account-a", policy)) == JsonSerializer.Serialize(saved));
        Check(store.Summary("account-b").MarketPreferences is null);
        Throws<InvalidOperationException>(() => store.ConfigureMarkets("account-a", policy with { UnitPriceUsd = "3.00" }));
        Throws<ArgumentException>(() => store.ConfigureMarkets("account-a", policy with { Providers = ["unknown"] }));
        Throws<ArgumentException>(() => store.ConfigureMarkets("account-a", policy with { Providers = ["surplus", "surplus"] }));
        Throws<ArgumentException>(() => store.ConfigureMarkets("account-a", policy with { RightsConfirmed = false }));
        Throws<ArgumentException>(() => store.ConfigureMarkets("account-a", policy with { UnitPriceUsd = "0.001" }));
        Throws<ArgumentException>(() => store.ConfigureMarkets("account-a", policy with { Providers = [] }));
        Check(!File.ReadAllText(Directory.GetFiles(root, "*.enc").Single()).Contains("surplus"));
        Throws<ArgumentException>(() => store.CreateListing("account-a", new(Guid.NewGuid().ToString("D"), holdingId, 1, "2.00", ["unknown"])));

    }
    using (var reloaded = new InferenceHoldings(root, key))
    {
        Check(reloaded.Read("account-a", holdingId).Analysis == registration.Analysis);
        Check(reloaded.Summary("account-a").MarketPreferences?.UnitPriceUsd == 2.50m);
        Check(reloaded.Summary("account-a").Listings.Single().Id == listingId);
        var success = 0;
        Parallel.For(0, 10, _ => { try { reloaded.CreateListing("account-a", new(Guid.NewGuid().ToString("D"), holdingId, 1, "1.00")); Interlocked.Increment(ref success); } catch (InvalidOperationException) { } });
        Check(success == 5);
        Check(reloaded.Summary("account-a").AvailableLicenses == 0 && reloaded.Summary("account-a").ReservedLicenses == 5);
    }
    using (var wrongKey = new InferenceHoldings(root, RandomNumberGenerator.GetBytes(32))) Throws<CryptographicException>(() => wrongKey.Summary("account-a"));
    var accountA = Directory.GetFiles(root, "*.enc").Single();
    var accountB = Path.Combine(root, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("account-b"))) + ".json.enc");
    File.Copy(accountA, accountB);
    using (var store = new InferenceHoldings(root, key)) Throws<CryptographicException>(() => store.Summary("account-b"));
    var document = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(accountA))!;
    var ciphertext = document["ciphertext"].GetBytesFromBase64(); ciphertext[0] ^= 1;
    var changed = new { version = 1, nonce = document["nonce"].GetBytesFromBase64(), ciphertext, tag = document["tag"].GetBytesFromBase64() };
    File.WriteAllText(accountA, JsonSerializer.Serialize(changed));
    using (var store = new InferenceHoldings(root, key)) Throws<CryptographicException>(() => store.Summary("account-a"));
    Throws<ArgumentException>(() => new InferenceHoldings(root, new byte[16]));
    using (var automation = new InferenceHoldings(Path.Combine(root, "automation"), key))
    {
        automation.ConfigureMarkets("auto-account", new(Guid.NewGuid().ToString("D"), ["surplus"], true, true, "2.00", true));
        var item = automation.Register("auto-account", registration);
        automation.Register("auto-account", registration);
        var result = automation.Summary("auto-account");
        Check(result.Listings.Length == 1 && result.ReservedLicenses == 5 && result.AvailableLicenses == 0);
        Check(result.Listings[0].Providers!.SequenceEqual(new[] { "surplus" }));
        Check(result.SoldLicenses == 0 && result.SettledRevenueUsd == 0m && !result.MarketplaceConnected);
        var serviceRequest = new InferenceServiceRequest(Guid.NewGuid().ToString("D"), "surplus", "My analysis API", "market-v1", "5.00", true);
        var draft = automation.CreateServiceDraft("auto-account", serviceRequest);
        Check(draft.Kind == "model-serving" && draft.Status == "draft");
        Check(automation.CreateServiceDraft("auto-account", serviceRequest).Id == draft.Id);
        Check(automation.Summary("other-account").ServiceDrafts!.Length == 0);
        Throws<InvalidOperationException>(() => automation.CreateServiceDraft("auto-account", serviceRequest with { RequestId = Guid.NewGuid().ToString("D") }));
        Throws<ArgumentException>(() => automation.CreateServiceDraft("auto-account", serviceRequest with { ProviderId = "unknown" }));
        Throws<ArgumentException>(() => automation.CreateServiceDraft("auto-account", serviceRequest with { RightsConfirmed = false }));
        Throws<ArgumentException>(() => automation.CreateServiceDraft("auto-account", serviceRequest with { ModelReference = "https://attacker.example" }));
        Throws<ArgumentException>(() => automation.CreateServiceDraft("auto-account", serviceRequest with { DailyCostLimitUsd = "0.001" }));
        Throws<KeyNotFoundException>(() => automation.CancelServiceDraft("other-account", new(Guid.NewGuid().ToString("D"), draft.Id)));
        foreach (var provider in new[] { "morpheus", "akash", "io-net", "nosana" })
        {
            var plan = automation.CreateServiceDraft("auto-account", serviceRequest with { RequestId = Guid.NewGuid().ToString("D"), ProviderId = provider });
            Check(plan.Kind == (provider == "morpheus" ? "model-serving" : provider == "bittensor" ? "subnet-miner" : "compute-provider"));
        }
        var cancelService = new InferenceServiceCancelRequest(Guid.NewGuid().ToString("D"), draft.Id);
        automation.CancelServiceDraft("auto-account", cancelService); automation.CancelServiceDraft("auto-account", cancelService);
        Check(automation.Summary("auto-account").ServiceDrafts!.Single(x => x.Id == draft.Id).Status == "cancelled");
        Check(automation.Summary("auto-account").SettledRevenueUsd == 0m);
        Throws<ArgumentException>(() => automation.ConfigureMarkets("alice", new(Guid.NewGuid().ToString("D"), ["bittensor"], false, false, "1.00", false)));
        Throws<ArgumentException>(() => automation.CreateServiceDraft("alice", new(Guid.NewGuid().ToString("D"), "bittensor", "Deferred subnet", "miner-v1", "1.00", true)));

    }
    Console.WriteLine($"Passed {checks} encrypted inference inventory/accounting checks.");
}
finally { CryptographicOperations.ZeroMemory(key); Directory.Delete(root, true); }
