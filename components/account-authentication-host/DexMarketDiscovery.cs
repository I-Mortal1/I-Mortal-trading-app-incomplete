using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

public sealed record DiscoveredPair(string Id, string Market, string Kind, string Instrument, string TokenIn, string TokenOut);
public sealed record DexDiscoveryPage(string ExchangeId, string Network, DiscoveredPair[] Items, string? NextCursor,
    string Coverage, string Message, DateTimeOffset ObservedAt, bool ExecutionAuthorized = false);

// Public read-only metadata. This class cannot access a wallet, sign, authorize
// a grant, submit orders, accept a client URL, or export provider credentials.
public sealed class DexMarketDiscovery(HttpClient http, IConfiguration configuration, string catalogPath)
{
    readonly JsonObject catalog = JsonNode.Parse(File.ReadAllText(catalogPath))!.AsObject();
    readonly Dictionary<string, (DateTimeOffset At, JsonNode Value)> cache = new();
    readonly SemaphoreSlim gate = new(1, 1);
    static string S(JsonNode? node) => node?.ToString() ?? "";
    static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    static JsonArray Array(JsonNode? node) => node as JsonArray ?? throw new InvalidDataException();
    static string Text(JsonNode? node, int max = 160)
    {
        var value = S(node);
        if (value.Length == 0 || value.Length > max || value.Any(char.IsControl)) throw new InvalidDataException();
        return value;
    }
    static string Symbol(JsonNode token, string id = "address")
    {
        var symbol = S(token["symbol"]);
        return symbol.Length > 0 && symbol.Length <= 100 && !symbol.Any(char.IsControl) ? symbol : Text(token[id]);
    }
    static DiscoveredPair Pair(string venue, string network, string kind, string instrument, string a, string b, string tokenA, string tokenB)
        => new(Hash(string.Join('\n', venue, network, kind, instrument, tokenA, tokenB)), a == b ? tokenA + "/" + tokenB : a + "/" + b, kind, instrument, tokenA, tokenB);

    async Task<JsonNode> Read(string url, object? body, CancellationToken ct, string? bearer = null, string? apiKey = null)
    {
        using var request = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, url);
        if (body is not null) request.Content = JsonContent.Create(body);
        if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (apiKey is not null) request.Headers.Add("x-api-key", apiKey);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > 16 * 1024 * 1024) throw new InvalidDataException();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var output = new MemoryStream();
        var buffer = new byte[16384]; int length;
        while ((length = await stream.ReadAsync(buffer, ct)) != 0)
        {
            if (output.Length + length > 16 * 1024 * 1024) throw new InvalidDataException();
            output.Write(buffer, 0, length);
        }
        return JsonNode.Parse(output.ToArray(), documentOptions: new JsonDocumentOptions { MaxDepth = 48 }) ?? throw new InvalidDataException();
    }
    async Task<JsonNode> Cached(string key, Func<Task<JsonNode>> fetch, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            if (cache.TryGetValue(key, out var found) && found.At > DateTimeOffset.UtcNow.AddSeconds(-60)) return found.Value.DeepClone();
            var value = await fetch();
            if (cache.Count > 100) cache.Clear();
            cache[key] = (DateTimeOffset.UtcNow, value.DeepClone());
            return value;
        }
        finally { gate.Release(); }
    }
    static string Cursor(int source, string after, int page) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new { source, after, page })).TrimEnd('=').Replace('+','-').Replace('/','_');
    static (int Source, string After, int Page) Decode(string? cursor)
    {
        if (cursor is null) return (0, "", 1);
        if (!Regex.IsMatch(cursor, "^[A-Za-z0-9_-]{1,768}$")) throw new ArgumentException();
        try
        {
            var text = cursor.Replace('-','+').Replace('_','/');
            using var doc = JsonDocument.Parse(Convert.FromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '=')));
            var root = doc.RootElement; var source = root.GetProperty("source").GetInt32(); var after = root.GetProperty("after").GetString()!; var page = root.GetProperty("page").GetInt32();
            if (source < 0 || source > 128 || page < 1 || page > 10000000 || !Regex.IsMatch(after, "^[a-zA-Z0-9:._@-]{0,160}$")) throw new ArgumentException();
            return (source, after, page);
        }
        catch { throw new ArgumentException(); }
    }
    static DexDiscoveryPage Slice(string venue, string network, IEnumerable<DiscoveredPair> pairs, string after, string coverage, string message)
    {
        var all = pairs.DistinctBy(x => x.Id).OrderBy(x => x.Id, StringComparer.Ordinal).ToArray();
        var remaining = all.Where(p => string.CompareOrdinal(p.Id,after)>0).Take(101).ToArray();
        var result = remaining.Take(100).ToArray();
        return new(venue, network, result, remaining.Length>100 ? Cursor(0,result.Last().Id,1) : null, coverage, message, DateTimeOffset.UtcNow);
    }
    public async Task<DexDiscoveryPage> Search(string venue, string network, string? cursor, string? query, CancellationToken ct)
    {
        var profile = Array(catalog["providers"]).FirstOrDefault(p => S(p?["id"]) == venue);
        if (profile is null || S(profile["category"]) != "dex" || !Array(profile["networks"]).Any(n => S(n) == network)) throw new ArgumentException();
        var state = Decode(cursor);
        if (query?.Length > 200 || query?.Any(char.IsControl) == true) throw new ArgumentException();
        try
        {
            if (venue == "hyperliquid") return await Hyper(network, state.After, ct);
            if (venue == "curve") return await Curve(network, Text(profile["discoveryNetworkIds"]?[network], 32), state.After, ct);
            if (venue == "raydium") return await Raydium(network, state.Page, ct);
            if (venue == "jupiter") return await Jupiter(network, query, state.After, ct);
            return await Graph(venue, network, state.Source, state.After, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch
        {
            // Never return upstream bodies, URLs with credentials, exception text,
            // or a stale last-successful list represented as current availability.
            return new(venue, network, [], null, "unavailable", "Live market discovery is unavailable. No substitute pairs or trading permission were supplied.", DateTimeOffset.UtcNow);
        }
    }
    async Task<DexDiscoveryPage> Hyper(string network, string after, CancellationToken ct)
    {
        var root = await Cached("hyper", async () =>
        {
            var spot = await Read("https://api.hyperliquid.xyz/info", new { type = "spotMeta" }, ct);
            var dexs = await Read("https://api.hyperliquid.xyz/info", new { type = "perpDexs" }, ct);
            using var limit = new SemaphoreSlim(6);
            var jobs = Array(dexs).Select(async dex =>
            {
                await limit.WaitAsync(ct);
                try {
                var name = dex is null ? "" : Text(dex["name"], 80);
                var meta = await Read("https://api.hyperliquid.xyz/info", new { type = "meta", dex = name }, ct);
                return new JsonObject { ["dex"] = name, ["meta"] = meta };
                } finally { limit.Release(); }
            });
            var metas = new JsonArray((await Task.WhenAll(jobs)).Cast<JsonNode?>().ToArray());
            return new JsonObject { ["spot"] = spot, ["perps"] = metas };
        }, ct);
        var tokens = Array(root["spot"]?["tokens"]).ToDictionary(t => t!["index"]!.GetValue<int>());
        var pairs = new List<DiscoveredPair>();
        foreach (var row in Array(root["spot"]?["universe"]))
        {
            var ids = Array(row!["tokens"]); if (ids.Count != 2) throw new InvalidDataException();
            var a = tokens[ids[0]!.GetValue<int>()]!; var b = tokens[ids[1]!.GetValue<int>()]!;
            pairs.Add(Pair("hyperliquid", network, "spot", Text(row["name"]), Text(a["name"]), Text(b["name"]), Text(a["tokenId"]), Text(b["tokenId"])));
        }
        foreach (var dex in Array(root["perps"]))
        {
            var meta = dex!["meta"]!;
            var collateral = meta["collateralToken"]?.GetValue<int>() ?? 0;
            var quote = tokens[collateral]!;
            foreach (var row in Array(meta["universe"]))
            {
                if (row!["isDelisted"]?.GetValue<bool>() == true) continue;
                var name = Text(row["name"]);
                pairs.Add(Pair("hyperliquid", network, "perpetual", S(dex["dex"]) + ":" + name, name, Text(quote["name"]), name, Text(quote["tokenId"])));
            }
        }
        return Slice("hyperliquid", network, pairs, after, "api-universe", "Current HyperCore spot and perpetual metadata, including builder perpetual DEXs. Spot IDs and perpetual contracts are distinct. Availability is rechecked before approval.");
    }
    async Task<DexDiscoveryPage> Curve(string network, string slug, string after, CancellationToken ct)
    {
        var data = await Cached("curve:" + slug, () => Read("https://api.curve.finance/v1/getPools/all/" + Uri.EscapeDataString(slug), null, ct), ct);
        if (data["success"]?.GetValue<bool>() != true) throw new InvalidDataException();
        var pairs = new List<DiscoveredPair>();
        foreach (var pool in Array(data["data"]?["poolData"]))
        foreach (var field in new[] { "coins", "underlyingCoins" })
        {
            if (pool?[field] is not JsonArray coins) continue;
            for (int i = 0; i < coins.Count; i++) for (int j = 0; j < coins.Count; j++)
            {
                if (i == j) continue;
                var a = coins[i]!; var b = coins[j]!;
                if (S(a["address"]) == S(b["address"])) continue;
                pairs.Add(Pair("curve", network, field == "coins" ? "pool" : "underlying-pool", Text(pool!["address"]), Symbol(a), Symbol(b), Text(a["address"]), Text(b["address"])));
            }
        }
        return Slice("curve", network, pairs, after, "provider-pool-index", "Curve's all-pools API index, with coin addresses and underlying pool pairs. Newly created/unindexed pools and routed execution still require native verification.");
    }
    async Task<DexDiscoveryPage> Raydium(string network, int page, CancellationToken ct)
    {
        var root = await Cached("raydium:" + page, () => Read($"https://api-v3.raydium.io/pools/info/list?poolType=all&poolSortField=default&sortType=desc&pageSize=100&page={page}", null, ct), ct);
        if (root["success"]?.GetValue<bool>() != true) throw new InvalidDataException();
        var pairs = new List<DiscoveredPair>();
        var rows = Array(root["data"]?["data"]);
        if (rows.Count > 100) throw new InvalidDataException();
        var poolIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var pool in rows)
        {
            var a = pool!["mintA"]!; var b = pool["mintB"]!;
            var id=Text(pool["id"]);var mintA=Text(a["address"]);var mintB=Text(b["address"]);
            if(!poolIds.Add(id)||mintA==mintB)throw new InvalidDataException();
            pairs.Add(Pair("raydium", network, "pool", id, Symbol(a), Symbol(b), mintA, mintB));
            pairs.Add(Pair("raydium", network, "pool", id, Symbol(b), Symbol(a), mintB, mintA));
        }
        var more = root["data"]?["hasNextPage"]?.GetValue<bool>() ?? throw new InvalidDataException();
        if(more&&rows.Count==0)throw new InvalidDataException();
        return new("raydium", network, pairs.ToArray(), more ? Cursor(0,"",page + 1) : null, "provider-pool-index", "Paginated Raydium spot-pool API. Load more to browse subsequent pools; this is not a perpetual-market list or a guarantee of current liquidity.", DateTimeOffset.UtcNow);
    }
    async Task<DexDiscoveryPage> Jupiter(string network, string? query, string after, CancellationToken ct)
    {
        IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
        var key = configuration["DexDiscovery:JupiterApiKey"];
        if (string.IsNullOrEmpty(key)) return new("jupiter",network,[],null,"requires-data-connection","Jupiter token/route discovery requires its server-side data API key. There is no fixed exchange-pair universe. No sample markets are substituted.",DateTimeOffset.UtcNow);
        var parts = (query ?? "").Split('/');
        if (parts.Length != 2 || parts.Any(x => x.Trim().Length == 0)) return new("jupiter",network,[],null,"search-required","Enter BASE/QUOTE symbols or Solana mint addresses. Token discovery alone does not establish an executable route for your amount.",DateTimeOffset.UtcNow);
        var a = Array(await Read("https://api.jup.ag/tokens/v2/search?query=" + Uri.EscapeDataString(parts[0]),null,ct,apiKey:key));
        var b = Array(await Read("https://api.jup.ag/tokens/v2/search?query=" + Uri.EscapeDataString(parts[1]),null,ct,apiKey:key));
        var pairs = from x in a from y in b where S(x?["id"]) != S(y?["id"]) select Pair("jupiter",network,"route-candidate","jupiter-router",Symbol(x!,"id"),Symbol(y!,"id"),Text(x!["id"]),Text(y!["id"]));
        return Slice("jupiter",network,pairs,after,"token-search-not-route-verification","Jupiter token search results, not a complete market list. Exact mints and an executable amount-specific route must be verified in the protected native approval.");
    }
    async Task<DexDiscoveryPage> Graph(string venue, string network, int source, string after, CancellationToken ct)
    {
        IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
        var sources = configuration.GetSection("DexDiscovery:Subgraphs").GetChildren().Where(x => x["ExchangeId"] == venue && x["Network"] == network).ToArray();
        var key = configuration["DexDiscovery:GraphApiKey"];
        if (sources.Length == 0 || string.IsNullOrEmpty(key)) return new(venue,network,[],null,"requires-data-connection","Connect chain- and version-specific pool indexes for this venue. An Uniswap trading key is not a Graph data key. No sample pairs are substituted.",DateTimeOffset.UtcNow);
        if (source >= sources.Length) throw new InvalidDataException();
        var id = sources[source]["Id"]!; var version = sources[source]["Version"]!;
        if (!Regex.IsMatch(id ?? "", "^[A-Za-z0-9]{20,100}$") || !new[] { "v2","v3","v4","classic" }.Contains(version)) throw new InvalidDataException();
        var entity = version == "v2" ? "pairs" : "pools";
        var query = "query($after:ID!){" + entity + "(first:100,orderBy:id,orderDirection:asc,where:{id_gt:$after}){id token0{id symbol} token1{id symbol}}}";
        var root = await Read("https://gateway.thegraph.com/api/subgraphs/id/" + id, new { query, variables = new { after } }, ct, bearer:key);
        if (root["errors"] is not null) throw new InvalidDataException();
        var rows = Array(root["data"]?[entity]); var pairs = new List<DiscoveredPair>();
        foreach (var row in rows)
        {
            var a = row!["token0"]!; var b = row["token1"]!; var pool = Text(row["id"]);
            pairs.Add(Pair(venue,network,version,pool,Symbol(a,"id"),Symbol(b,"id"),Text(a["id"]),Text(b["id"])));
            pairs.Add(Pair(venue,network,version,pool,Symbol(b,"id"),Symbol(a,"id"),Text(b["id"]),Text(a["id"])));
        }
        var next = rows.Count == 100 ? Cursor(source,Text(rows.Last()!["id"]),1) : source + 1 < sources.Length ? Cursor(source + 1,"",1) : null;
        return new(venue,network,pairs.ToArray(),next,"configured-index-coverage","Pools from configured chain/version indexes. Load every page to exhaust those indexes. Coverage across all factories, protocol versions, hooks and routed pairs is not established.",DateTimeOffset.UtcNow);
    }
}
