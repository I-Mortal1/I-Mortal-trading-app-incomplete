using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public sealed record InferenceRegistration(string RequestId, string Title, string Market, string AgentReference,
    string Analysis, int Licenses, bool RightsConfirmed);
public sealed record InferenceListingRequest(string RequestId, string HoldingId, int Licenses, string UnitPriceUsd, string[]? Providers = null);
public sealed record InferenceMarketRequest(string RequestId, string[] Providers, bool AutoCollect, bool AutoPrepareDrafts, string UnitPriceUsd, bool RightsConfirmed);
public sealed record InferenceMarketPreferences(string[] Providers, bool AutoCollect, bool AutoPrepareDrafts, decimal UnitPriceUsd, bool RightsConfirmed, DateTimeOffset UpdatedAt);
public sealed record InferenceServiceRequest(string RequestId, string ProviderId, string Title, string ModelReference,
    string DailyCostLimitUsd, bool RightsConfirmed);
public sealed record InferenceServiceCancelRequest(string RequestId, string ServiceId);
public sealed record InferenceServiceDraft(string Id, string ProviderId, string Kind, string Title, string ModelReference,
    decimal DailyCostLimitUsd, string Status, DateTimeOffset CreatedAt);
public sealed record InferenceCancelRequest(string RequestId, string ListingId);
public sealed record InferenceReadRequest(string HoldingId);
public sealed record InferenceHolding(string Id, string Title, string Market, string AgentReference,
    string Analysis, string ContentSha256, int Licenses, DateTimeOffset RegisteredAt, string SourceStatus = "user-registered-unverified");
public sealed record InferenceListing(string Id, string HoldingId, int Licenses, decimal UnitPriceUsd,
    string Status, DateTimeOffset CreatedAt, string[]? Providers = null);
public sealed record InferenceLedgerEntry(long Sequence, string RequestId, string Operation, string ReferenceId,
    int Licenses, DateTimeOffset At, string RequestDigest);
public sealed record InferenceInventory(string AccountId, List<InferenceHolding> Holdings,
    List<InferenceListing> Listings, List<InferenceLedgerEntry> Ledger, InferenceMarketPreferences? MarketPreferences = null, List<InferenceServiceDraft>? ServiceDrafts = null);
public sealed record InferenceHoldingSummary(string Id, string Title, string Market, string AgentReference,
    string ContentSha256, int Licenses, int ReservedLicenses, int AvailableLicenses, DateTimeOffset RegisteredAt, string SourceStatus = "user-registered-unverified");
public sealed record InferenceAccountSummary(InferenceHoldingSummary[] Holdings, InferenceListing[] Listings,
    InferenceLedgerEntry[] Ledger, int AvailableLicenses, int ReservedLicenses, int SoldLicenses,
    decimal SettledRevenueUsd, bool MarketplaceConnected, InferenceMarketPreferences? MarketPreferences = null, InferenceServiceDraft[]? ServiceDrafts = null);

// Development account-content storage, separate from wallet keys and the frozen
// TrustBroker authority domain. The host still rejects production startup.
// A caller supplies a persistent 256-bit storage key through secure configuration.
// No key file is created, and nothing is stored under publicly served wwwroot.
public sealed class InferenceHoldings : IDisposable
{
    private readonly string root;
    private readonly byte[] key;
    private readonly FileStream lease;
    private readonly object gate = new();
    private readonly JsonSerializerOptions json = new(JsonSerializerDefaults.Web);
    private readonly TimeProvider clock;
    private sealed record Envelope(int Version, byte[] Nonce, byte[] Ciphertext, byte[] Tag);
    public InferenceHoldings(string root, byte[] encryptionKey, TimeProvider? clock = null)
    {
        if (encryptionKey.Length != 32) throw new ArgumentException("A 256-bit storage encryption key is required.");
        this.root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        this.clock = clock ?? TimeProvider.System;PrivateInventoryFiles.CreateDirectory(this.root);
        var opened=PrivateInventoryFiles.Lease(this.root);
        try{this.key=encryptionKey.ToArray();lease=opened;}catch{opened.Dispose();throw;}
    }
    private static void Account(string accountId)
    {
        if (string.IsNullOrWhiteSpace(accountId) || accountId.Length > 128 || accountId.Any(char.IsControl)) throw new ArgumentException("Invalid account binding.");
    }
    private string PathFor(string accountId) => Path.Combine(root, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(accountId))) + ".json.enc");
    private byte[] AssociatedData(string accountId) => Encoding.UTF8.GetBytes("I-MORTAL/INFERENCE-ACCOUNT/V1/" + accountId);
    private InferenceInventory Load(string accountId)
    {
        Account(accountId);PrivateInventoryFiles.CheckDirectory(root);var path = PathFor(accountId);
        if (!Path.Exists(path)) return new(accountId, [], [], []);
        var envelope = JsonSerializer.Deserialize<Envelope>(PrivateInventoryFiles.Read(root,path,64*1024*1024), json) ?? throw new CryptographicException("Invalid inference storage.");
        if (envelope.Version != 1 || envelope.Nonce.Length != 12 || envelope.Tag.Length != 16) throw new CryptographicException("Invalid inference storage.");
        var clear = new byte[envelope.Ciphertext.Length];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(envelope.Nonce, envelope.Ciphertext, envelope.Tag, clear, AssociatedData(accountId));
            var inventory = JsonSerializer.Deserialize<InferenceInventory>(clear, json) ?? throw new CryptographicException("Invalid inference storage.");
            if (inventory.AccountId != accountId) throw new CryptographicException("Inference account binding mismatch.");
            return inventory;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
    private void Save(InferenceInventory inventory)
    {
        var clear = JsonSerializer.SerializeToUtf8Bytes(inventory, json);
        var nonce = RandomNumberGenerator.GetBytes(12); var cipher = new byte[clear.Length]; var tag = new byte[16];
        try
        {
            using var aes = new AesGcm(key, 16); aes.Encrypt(nonce, clear, cipher, tag, AssociatedData(inventory.AccountId));
            PrivateInventoryFiles.Write(root,PathFor(inventory.AccountId),JsonSerializer.SerializeToUtf8Bytes(new Envelope(1,nonce,cipher,tag),json));
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
    private string Digest<T>(T request) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(request, json)));
    private static void RequestId(string id) { if (!Guid.TryParseExact(id, "D", out _)) throw new ArgumentException("Invalid request ID."); }
    private static string Text(string value, int maximum)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maximum || value.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t'))) throw new ArgumentException("Invalid inference text.");
        return value.Trim();
    }
    private static InferenceLedgerEntry? Replay(InferenceInventory inventory, string id, string operation, string digest)
    {
        var previous = inventory.Ledger.SingleOrDefault(x => x.RequestId == id);
        if (previous is not null && (previous.Operation != operation || previous.RequestDigest != digest)) throw new InvalidOperationException("IDEMPOTENCY_CONFLICT");
        return previous;
    }
    private void Entry(InferenceInventory inventory, string requestId, string operation, string reference, int licenses, string digest) =>
        inventory.Ledger.Add(new(inventory.Ledger.Count + 1L, requestId, operation, reference, licenses, clock.GetUtcNow(), digest));
    public InferenceHolding Register(string accountId, InferenceRegistration request)
    {
        RequestId(request.RequestId);
        if (!request.RightsConfirmed || request.Licenses is < 1 or > 1000000) throw new ArgumentException("Confirm rights and a valid license quantity.");
        var normalized = request with { Title = Text(request.Title, 120), Market = Text(request.Market, 80), AgentReference = Text(request.AgentReference, 120), Analysis = Text(request.Analysis, 4096) };
        lock (gate)
        {
            var inventory = Load(accountId); var digest = Digest(normalized);
            if (Replay(inventory, request.RequestId, "register", digest) is { } previous) return inventory.Holdings.Single(x => x.Id == previous.ReferenceId);
            if (inventory.Holdings.Count >= 1000) throw new InvalidOperationException("INFERENCE_ACCOUNT_CAPACITY_REACHED");
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized.Analysis)));
            if (inventory.Holdings.Any(x => x.ContentSha256 == hash)) throw new InvalidOperationException("INFERENCE_ALREADY_REGISTERED");
            var holding = new InferenceHolding(Guid.NewGuid().ToString("D"), normalized.Title, normalized.Market, normalized.AgentReference,
                normalized.Analysis, hash, normalized.Licenses, clock.GetUtcNow());
            inventory.Holdings.Add(holding); Entry(inventory, request.RequestId, "register", holding.Id, holding.Licenses, digest);
            // Internal reservations only. Saving a preference never authorizes a
            // provider upload, credential disclosure, payment or external sale.
            if (inventory.MarketPreferences is { AutoPrepareDrafts: true, RightsConfirmed: true } policy && policy.Providers.Any(MarketIds.Contains))
            {
                if (policy.Providers.Length == 0 || inventory.Listings.Count >= 1000) throw new InvalidOperationException("INFERENCE_LISTING_CAPACITY_REACHED");
                var draft = new InferenceListing(Guid.NewGuid().ToString("D"), holding.Id, holding.Licenses, policy.UnitPriceUsd, "draft", clock.GetUtcNow(), policy.Providers.Where(MarketIds.Contains).ToArray());
                inventory.Listings.Add(draft);
                Entry(inventory, Guid.NewGuid().ToString("D"), "auto-reserve-listing", draft.Id, draft.Licenses, digest);
            }
            Save(inventory); return holding;
        }
    }
    private static readonly HashSet<string> MarketIds = ["morpheus", "akash", "io-net", "nosana", "surplus"];
    private static string[] Providers(string[]? providers)
    {
        if (providers is null) return [];
        if (providers.Length > 6 || providers.Any(x => x is null || !MarketIds.Contains(x)) || providers.Distinct().Count() != providers.Length)
            throw new ArgumentException("Invalid inference provider selection.");
        return providers.Order(StringComparer.Ordinal).ToArray();
    }
    public InferenceMarketPreferences ConfigureMarkets(string accountId, InferenceMarketRequest request)
    {
        RequestId(request.RequestId);
        if (!decimal.TryParse(request.UnitPriceUsd, System.Globalization.NumberStyles.AllowDecimalPoint, System.Globalization.CultureInfo.InvariantCulture, out var price)
            || price <= 0 || price > 1000000 || decimal.Round(price, 2) != price
            || (request.AutoCollect || request.AutoPrepareDrafts) && !request.RightsConfirmed)
            throw new ArgumentException("Invalid collection policy or price.");
        var normalized = request with { Providers = Providers(request.Providers ?? throw new ArgumentException("Providers required.")) };
        if (normalized.AutoPrepareDrafts && normalized.Providers.Length == 0) throw new ArgumentException("Select destination providers.");
        lock (gate)
        {
            var inventory = Load(accountId); var digest = Digest(normalized);
            if (Replay(inventory, request.RequestId, "configure-markets", digest) is not null)
                return inventory.MarketPreferences ?? throw new InvalidOperationException("Missing preferences.");
            if (inventory.Ledger.Count >= 10000) throw new InvalidOperationException("INFERENCE_ACCOUNT_CAPACITY_REACHED");
            var preferences = new InferenceMarketPreferences(normalized.Providers, normalized.AutoCollect, normalized.AutoPrepareDrafts, price, normalized.RightsConfirmed, clock.GetUtcNow());
            inventory = inventory with { MarketPreferences = preferences };
            Entry(inventory, request.RequestId, "configure-markets", "market-policy", 0, digest);
            Save(inventory); return preferences;
        }
    }
    public InferenceListing CreateListing(string accountId, InferenceListingRequest request)
    {
        RequestId(request.RequestId);
        request = request with { Providers = Providers(request.Providers) };
        if (!decimal.TryParse(request.UnitPriceUsd, System.Globalization.NumberStyles.AllowDecimalPoint, System.Globalization.CultureInfo.InvariantCulture, out var price) || price <= 0 || price > 1000000 || decimal.Round(price, 2) != price || request.Licenses < 1) throw new ArgumentException("Invalid price or license quantity.");
        lock (gate)
        {
            var inventory = Load(accountId); var digest = Digest(request);
            if (Replay(inventory, request.RequestId, "reserve-listing", digest) is { } previous) return inventory.Listings.Single(x => x.Id == previous.ReferenceId);
            var holding = inventory.Holdings.SingleOrDefault(x => x.Id == request.HoldingId) ?? throw new KeyNotFoundException();
            var reserved = inventory.Listings.Where(x => x.HoldingId == holding.Id && x.Status == "draft").Sum(x => x.Licenses);
            if (request.Licenses > holding.Licenses - reserved) throw new InvalidOperationException("INSUFFICIENT_INFERENCE_LICENSES");
            if (inventory.Listings.Count >= 1000) throw new InvalidOperationException("INFERENCE_LISTING_CAPACITY_REACHED");
            var listing = new InferenceListing(Guid.NewGuid().ToString("D"), holding.Id, request.Licenses, price, "draft", clock.GetUtcNow(), request.Providers);
            inventory.Listings.Add(listing); Entry(inventory, request.RequestId, "reserve-listing", listing.Id, listing.Licenses, digest); Save(inventory); return listing;
        }
    }
    public void CancelListing(string accountId, InferenceCancelRequest request)
    {
        RequestId(request.RequestId);
        lock (gate)
        {
            var inventory = Load(accountId); var digest = Digest(request);
            if (Replay(inventory, request.RequestId, "cancel-listing", digest) is not null) return;
            var index = inventory.Listings.FindIndex(x => x.Id == request.ListingId);
            if (index < 0) throw new KeyNotFoundException();
            var listing = inventory.Listings[index];
            if (listing.Status != "draft") throw new InvalidOperationException("LISTING_NOT_ACTIVE");
            inventory.Listings[index] = listing with { Status = "cancelled" };
            Entry(inventory, request.RequestId, "cancel-listing", listing.Id, listing.Licenses, digest); Save(inventory);
        }
    }
    public InferenceServiceDraft CreateServiceDraft(string accountId, InferenceServiceRequest request)
    {
        RequestId(request.RequestId);
        if (!MarketIds.Contains(request.ProviderId ?? "") || !request.RightsConfirmed
            || !decimal.TryParse(request.DailyCostLimitUsd, System.Globalization.NumberStyles.AllowDecimalPoint, System.Globalization.CultureInfo.InvariantCulture, out var cap)
            || cap <= 0 || cap > 10000 || decimal.Round(cap, 2) != cap) throw new ArgumentException("Invalid provider service request.");
        var normalized = request with { Title = Text(request.Title, 120), ModelReference = Text(request.ModelReference, 120) };
        // References are identifiers only. Browser input cannot become a serving
        // URL, filesystem path, model download, executable or signing operation.
        if (normalized.ModelReference.Any(c => !(char.IsAsciiLetterOrDigit(c) || "-_.:".Contains(c)))) throw new ArgumentException("Invalid approved model or compute reference.");
        lock (gate)
        {
            var inventory = Load(accountId); var digest = Digest(normalized);
            var drafts = inventory.ServiceDrafts ?? [];
            if (Replay(inventory, request.RequestId, "prepare-service", digest) is { } previous) return drafts.Single(x => x.Id == previous.ReferenceId);
            if (drafts.Count >= 100 || drafts.Any(x => x.ProviderId == request.ProviderId && x.ModelReference == normalized.ModelReference && x.Status == "draft")) throw new InvalidOperationException("SERVICE_DRAFT_EXISTS_OR_CAPACITY_REACHED");
            var kind = request.ProviderId is "surplus" or "morpheus" ? "model-serving" : request.ProviderId == "bittensor" ? "subnet-miner" : "compute-provider";
            var draft = new InferenceServiceDraft(Guid.NewGuid().ToString("D"), request.ProviderId!, kind, normalized.Title, normalized.ModelReference, cap, "draft", clock.GetUtcNow());
            drafts.Add(draft); inventory = inventory with { ServiceDrafts = drafts };
            Entry(inventory, request.RequestId, "prepare-service", draft.Id, 0, digest); Save(inventory); return draft;
        }
    }
    public void CancelServiceDraft(string accountId, InferenceServiceCancelRequest request)
    {
        RequestId(request.RequestId);
        lock (gate)
        {
            var inventory = Load(accountId); var digest = Digest(request);
            if (Replay(inventory, request.RequestId, "cancel-service", digest) is not null) return;
            var drafts = inventory.ServiceDrafts ?? []; var index = drafts.FindIndex(x => x.Id == request.ServiceId);
            if (index < 0) throw new KeyNotFoundException();
            if (drafts[index].Status != "draft") throw new InvalidOperationException("SERVICE_NOT_DRAFT");
            drafts[index] = drafts[index] with { Status = "cancelled" };
            Entry(inventory, request.RequestId, "cancel-service", request.ServiceId, 0, digest); Save(inventory);
        }
    }
    public InferenceHolding Read(string accountId, string holdingId)
    {
        lock (gate) return Load(accountId).Holdings.SingleOrDefault(x => x.Id == holdingId) ?? throw new KeyNotFoundException();
    }
    public InferenceAccountSummary Summary(string accountId)
    {
        lock (gate)
        {
            var inventory = Load(accountId);
            var holdings = inventory.Holdings.Select(x =>
            {
                var reserved = inventory.Listings.Where(y => y.HoldingId == x.Id && y.Status == "draft").Sum(y => y.Licenses);
                return new InferenceHoldingSummary(x.Id, x.Title, x.Market, x.AgentReference, x.ContentSha256, x.Licenses, reserved, x.Licenses - reserved, x.RegisteredAt, x.SourceStatus);
            }).ToArray();
            return new(holdings, inventory.Listings.ToArray(), inventory.Ledger.ToArray(), holdings.Sum(x => x.AvailableLicenses), holdings.Sum(x => x.ReservedLicenses), 0, 0m, false, inventory.MarketPreferences, inventory.ServiceDrafts?.ToArray() ?? []);
        }
    }
    public void Dispose() { lease.Dispose(); CryptographicOperations.ZeroMemory(key); }
}

public sealed class InferenceStorage(InferenceHoldings? store) : IDisposable
{
    public InferenceHoldings? Store { get; } = store;
    public void Dispose() => Store?.Dispose();
}
