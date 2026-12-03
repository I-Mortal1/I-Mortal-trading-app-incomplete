using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Caching.Memory;

public sealed record MarketNetwork(string Id, string Name, string? Icon);
public sealed record MarketToken(string Source, string Network, string Name, string Symbol, string Address,
    decimal? PriceUsd, decimal? Change24h, decimal? MarketCapUsd, string Url, string? Icon, DateTimeOffset ObservedAt, string? DetailKey = null, string ContractStatus = "unavailable", string? ContractSource = null, string? ProjectId = null,long? CoinMarketCapId = null,int? MarketRank = null,bool? ActiveMarket = null);
public sealed record MarketSourceStatus(string Source, string Status, int Count, bool HasMore = false, string? Coverage = null, int? NextPage = null);
public sealed record MarketSnapshot(MarketToken[] Tokens, MarketSourceStatus[] Sources, DateTimeOffset ObservedAt, int Page = 1, string Network = "all");
public sealed record MarketIcon(byte[] Bytes, string ContentType);

// Read-only public data. Fixed upstream hosts, bounded responses, no redirects,
// no cookies, and no account or exchange trading credentials are sent upstream.
public sealed partial class MarketFeed : IDisposable
{
    readonly HttpClient client;
    readonly string? geckoProKey;
    readonly string? cmcApiKey;
    readonly string? geckoDemoKey;
    static readonly string[] Sources = ["coinmarketcap","geckoterminal","bankr","kraken","coinbase","binance"];
    readonly MemoryCache imageCache = new(new MemoryCacheOptions { SizeLimit = 64 * 1024 * 1024 });
    readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 256 });
    readonly ConcurrentDictionary<string, string> networkAliases = new();
    readonly SemaphoreSlim[] priceLocks = Enumerable.Range(0,256).Select(_=>new SemaphoreSlim(1)).ToArray();
    readonly SemaphoreSlim[] feedLocks = Enumerable.Range(0,16).Select(_=>new SemaphoreSlim(1)).ToArray();
    readonly SemaphoreSlim networkLock = new(1);
    readonly SemaphoreSlim contractLock = new(1);
    readonly MemoryCache logoRegistry = new(new MemoryCacheOptions { SizeLimit = 32768 });
    readonly SemaphoreSlim[] logoLocks = Enumerable.Range(0,32).Select(_=>new SemaphoreSlim(1)).ToArray();
    static readonly HashSet<string> ImageHosts = new(StringComparer.OrdinalIgnoreCase)
        { "raw.githubusercontent.com", "coin-images.coingecko.com", "assets.coingecko.com", "s2.coinmarketcap.com", "assets.geckoterminal.com", "ipfs.io", "ipfs.filebase.io", "gateway.pinata.cloud", "pump.mypinata.cloud", "axiomtrading.sfo3.cdn.digitaloceanspaces.com" };
    public MarketFeed(HttpClient client, string? geckoProKey = null, string? cmcApiKey = null,string? geckoDemoKey = null) { this.geckoDemoKey=string.IsNullOrWhiteSpace(geckoDemoKey)?null:geckoDemoKey;this.cmcApiKey=string.IsNullOrWhiteSpace(cmcApiKey)?null:cmcApiKey; this.client = client; this.geckoProKey = string.IsNullOrWhiteSpace(geckoProKey) ? null : geckoProKey; }
    static string Text(JsonElement value, string name, int max = 160) => value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var item) && item.ValueKind == JsonValueKind.String ? (item.GetString() ?? "")[..Math.Min(max, (item.GetString() ?? "").Length)] : "";
    static long? CmcId(JsonElement row)=>Number(row,"id") is decimal id&&id>0&&id<=long.MaxValue&&decimal.Truncate(id)==id?(long)id:null;
    static int? CmcRank(JsonElement row)=>(Number(row,"rank")??Number(row,"cmc_rank")) is decimal rank&&rank>0&&rank<=int.MaxValue?(int)rank:null;
    static bool? CmcActive(JsonElement row)=>Number(row,"is_active") switch{1=>true,0=>false,_=>null};
    static JsonElement Child(JsonElement value, string name) => value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var item) ? item : default;
    static IEnumerable<JsonElement> Rows(JsonElement value) => value.ValueKind == JsonValueKind.Array ? value.EnumerateArray() : [];
    static decimal? Number(JsonElement value, string name) { var item = Child(value, name); return item.ValueKind is JsonValueKind.Number or JsonValueKind.String && decimal.TryParse(item.ValueKind == JsonValueKind.String ? item.GetString() : item.GetRawText(), NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? number : null; }
    string Chain(string value) => networkAliases.TryGetValue(value.ToLowerInvariant(),out var canonical) ? canonical : value.ToLowerInvariant() switch { "ethereum" => "eth", "binance-smart-chain" or "bnb-smart-chain" or "bnb" => "bsc", "polygon" or "polygon-pos" => "polygon_pos", "optimistic-ethereum" => "optimism", "arbitrum-one" => "arbitrum", "avalanche" => "avax", "sui" => "sui-network", "sei" => "sei-network", "the-open-network" => "ton", "starknet" => "starknet-alpha", _ => value.ToLowerInvariant() };
    static bool SafeId(string value) => Regex.IsMatch(value, "^[a-zA-Z0-9_-]{1,100}$");
    static string NormalizeIpfs(string url) {
        if(url.StartsWith("ipfs://",StringComparison.OrdinalIgnoreCase)) {var path=url[7..];if(path.StartsWith("ipfs/"))path=path[5..];return "https://ipfs.filebase.io/ipfs/"+path;}
        if(Uri.TryCreate(url,UriKind.Absolute,out var uri)&&uri.Scheme=="https"&&uri.Host=="ipfs.io"&&uri.IsDefaultPort&&uri.UserInfo==""&&uri.AbsolutePath.StartsWith("/ipfs/"))return "https://ipfs.filebase.io"+uri.PathAndQuery;
        return url;
    }
    string? Icon(string url)
    {
        url=NormalizeIpfs(url);
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != "https" || !ImageHosts.Contains(uri.Host) || !uri.IsDefaultPort || uri.UserInfo != "") return null;
        if(uri.Host=="raw.githubusercontent.com"&&!Regex.IsMatch(uri.AbsolutePath,@"^/trustwallet/assets/master/blockchains/[a-z0-9_-]+/info/logo\.png$"))return null;
        if(uri.Host is "ipfs.io" or "ipfs.filebase.io" or "gateway.pinata.cloud" or "pump.mypinata.cloud" && !Regex.IsMatch(uri.AbsolutePath,"^/ipfs/[a-zA-Z0-9]+(?:/[^?#]*)?$"))return null;
        var key = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(uri.AbsoluteUri)));
        logoRegistry.Set("url:"+key,uri.AbsoluteUri,new MemoryCacheEntryOptions{SlidingExpiration=TimeSpan.FromHours(24),Size=1});
        return "/market/icons/" + key;
    }
    string? NetworkArtwork(string id){
        var path=id switch{"eth"=>"ethereum","bsc"=>"smartchain","polygon_pos"=>"polygon","avax"=>"avalanchec","xrp"=>"ripple","dogecoin"=>"doge","sui-network"=>"sui","starknet-alpha"=>"starknet",_=>id};
        return new[]{"bitcoin","ethereum","solana","smartchain","polygon","avalanchec","arbitrum","optimism","base","litecoin","doge","ripple","cardano","polkadot","stellar","tron","ton","sui","aptos"}.Contains(path)?Icon($"https://raw.githubusercontent.com/trustwallet/assets/master/blockchains/{path}/info/logo.png"):null;
    }
    async Task<JsonDocument> Json(string url, CancellationToken token, int maxBytes = 2_000_000)
    {
        if(cmcApiKey is not null&&url.StartsWith("https://pro-api.coinmarketcap.com/public-api/",StringComparison.Ordinal))url=url.Replace("https://pro-api.coinmarketcap.com/public-api/","https://pro-api.coinmarketcap.com/",StringComparison.Ordinal);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if(cmcApiKey is not null&&request.RequestUri!.Host=="pro-api.coinmarketcap.com")request.Headers.Add("X-CMC_PRO_API_KEY",cmcApiKey);
        request.Headers.Accept.ParseAdd("application/json");
        if(geckoDemoKey is not null&&geckoProKey is null&&request.RequestUri!.Host=="api.coingecko.com")request.Headers.Add("x-cg-demo-api-key",geckoDemoKey);
        if(geckoProKey is not null && request.RequestUri!.Host == "pro-api.coingecko.com") request.Headers.Add("x-cg-pro-api-key",geckoProKey);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        response.EnsureSuccessStatusCode();
        if(request.RequestUri!.Host=="data-api.binance.vision"&&request.RequestUri.AbsolutePath.EndsWith("/exchangeInfo"))maxBytes=16_000_000;
        await response.Content.LoadIntoBufferAsync(maxBytes, token);
        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token), new JsonDocumentOptions { MaxDepth = 40 });
    }
    readonly object networkRefreshGate=new();
    Task<MarketNetwork[]>? networkRefresh;
    MarketNetwork[]? bundledNetworks;
    MarketNetwork[] BundledNetworks(){
        if(bundledNetworks is not null)return bundledNetworks;
        try{
            var relative=Path.Combine("wwwroot","data","network-catalog.json");var path=File.Exists(relative)?relative:Path.Combine("components","account-authentication-host",relative);
            using var doc=JsonDocument.Parse(File.ReadAllText(path));var rows=new List<MarketNetwork>();
            foreach(var row in Rows(Child(doc.RootElement,"networks"))){
                var id=Text(row,"id");var name=Text(row,"name");var platform=Text(row,"platform");if(!SafeId(id)||name=="")continue;
                if(SafeId(platform))networkAliases[platform]=id;
                var icon=NetworkArtwork(id)??Icon(Text(row,"image",2048));var local=Text(row,"local");
                if(icon is null&&Regex.IsMatch(local,@"^catalog-[a-z0-9_-]+\.(png|jpeg|webp|gif)$"))icon="/market/icons/"+Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("bundled-network:"+id+":"+local)));
                if(icon is not null&&Regex.IsMatch(local,@"^catalog-[a-z0-9_-]+\.(png|jpeg|webp|gif)$"))logoRegistry.Set("local:"+icon.Split('/').Last(),local,new MemoryCacheEntryOptions{SlidingExpiration=TimeSpan.FromHours(24),Size=1});
                rows.Add(new(id,name,icon));
            }
            rows.Add(new("bitcoin","Bitcoin",NetworkArtwork("bitcoin")));
            return bundledNetworks=rows.DistinctBy(n=>n.Id).DistinctBy(n=>n.Name.Trim(),StringComparer.OrdinalIgnoreCase).ToArray();
        }catch(Exception){return [];}
    }
    public Task<MarketNetwork[]> Networks(CancellationToken token){
        if(cache.TryGetValue("networks",out MarketNetwork[]? saved))return Task.FromResult(saved!);
        lock(networkRefreshGate){
            if(cache.TryGetValue("networks",out saved))return Task.FromResult(saved!);
            var bundled=BundledNetworks();
            if(bundled.Length>0){
                var ordered=bundled.OrderBy(n=>n.Id switch{"eth"=>0,"solana"=>1,"base"=>2,"bsc"=>3,"bitcoin"=>4,"arbitrum"=>5,_=>10}).ThenBy(n=>n.Name).ToArray();
                cache.Set("networks",ordered,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromMinutes(1),Size=1});
                if(networkRefresh is not {IsCompleted:false})networkRefresh=RefreshNetworks(CancellationToken.None,true);
                return Task.FromResult(ordered);
            }
            return RefreshNetworks(token);
        }
    }
    async Task<MarketNetwork[]> RefreshNetworks(CancellationToken token,bool force=false)
    {
        if (!force&&cache.TryGetValue("networks", out MarketNetwork[]? saved)) return saved!;
        await networkLock.WaitAsync(token);
        try
        {
            if (!force&&cache.TryGetValue("networks", out saved)) return saved!;
            var platforms = new Dictionary<string, string>();var platformsComplete=false;
            var seenPlatforms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using var platformBudget=CancellationTokenSource.CreateLinkedTokenSource(token);platformBudget.CancelAfter(TimeSpan.FromSeconds(3));
            try { using var doc = await Json("https://api.coingecko.com/api/v3/asset_platforms", platformBudget.Token); foreach (var row in Rows(doc.RootElement)) { var platformId=Text(row,"id");var platformImage=Text(Child(row,"image"),"small",1024);platforms[platformId]=platformImage; } platformsComplete=true;} catch (Exception) when (!token.IsCancellationRequested) { }
            var networks = new List<MarketNetwork>();
            var complete=platformsComplete;
            using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);budget.CancelAfter(TimeSpan.FromSeconds(5));
            try {
            for (int page = 1; page <= 8; page++)
            {
                using var doc = await Json($"https://api.geckoterminal.com/api/v2/networks?page={page}", budget.Token);
                if(Child(doc.RootElement,"data").ValueKind!=JsonValueKind.Array)throw new InvalidDataException("Invalid network directory.");
                var rows = Rows(Child(doc.RootElement, "data")).ToArray();
                foreach (var row in rows)
                {
                    var id = Text(row, "id"); var a = Child(row, "attributes"); if (!SafeId(id)) continue;
                    var platformId=Text(a,"coingecko_asset_platform_id");if(platformId!="")networkAliases[platformId]=id;
                    if(platformId!="" && !seenPlatforms.Add(platformId)) continue;
                    platforms.TryGetValue(platformId, out var image);
                    networks.Add(new(id, Text(a, "name"), NetworkArtwork(id)??Icon(image ?? "")));
                }
                if (rows.Length == 0 || Text(Child(doc.RootElement, "links"), "next", 1024) == "") break;
            }
            } catch(Exception) when(!token.IsCancellationRequested) { complete=false; }
            // A directory outage must not remove known chain filters. No trading permissions are implied.
            if(!complete||networks.Count==0) {
                (string Id,string Name,int? Coin)[] fallback=[("eth","Ethereum",1027),("solana","Solana",5426),("base","Base",null),("bsc","BNB Smart Chain",1839),("arbitrum","Arbitrum",11841),("optimism","Optimism",11840),("polygon_pos","Polygon",28321),("avax","Avalanche",5805)];
                foreach(var n in fallback)if(!networks.Any(existing=>existing.Id==n.Id))networks.Add(new(n.Id,n.Name,n.Coin is int coin?Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{coin}.png"):null));
            }
            networks.Add(new("bitcoin", "Bitcoin", Icon("https://s2.coinmarketcap.com/static/img/coins/64x64/1.png")));
            var bundled=BundledNetworks();
            if(!complete)networks.AddRange(bundled.Where(n=>!networks.Any(existing=>existing.Id==n.Id)));
            var ordered = networks.Select(n=>n with{Icon=bundled.FirstOrDefault(b=>b.Id==n.Id)?.Icon??NetworkArtwork(n.Id)??n.Icon}).DistinctBy(n => n.Id, StringComparer.OrdinalIgnoreCase).DistinctBy(n => n.Name.Trim(), StringComparer.OrdinalIgnoreCase).OrderBy(n => n.Id switch { "eth" => 0, "solana" => 1, "base" => 2, "bsc" => 3, "bitcoin" => 4, "arbitrum" => 5, _ => 10 }).ThenBy(n => n.Name).ToArray();
            cache.Set("networks", ordered, new MemoryCacheEntryOptions { AbsoluteExpirationRelativeToNow = complete?TimeSpan.FromHours(6):TimeSpan.FromMinutes(1), Size = 1 }); return ordered;
        }
        finally { networkLock.Release(); }
    }
    // The map includes listed projects without tracked markets, unlike ranked listings/latest.
    // Each directory page is cached independently so every official entry remains reachable.
    public async Task<MarketSnapshot> Search(string network, string source, int page, string query, CancellationToken token)
    {
        query=query.Trim().TrimStart('$').Trim();
        if(query.Length>160 || !SafeId(network) || (source!="all"&&!Sources.Contains(source)) || page<1 || page>10_000_000) throw new ArgumentException("Invalid market search.");
        if(query=="")return await Page(network,source,page,token);
        if(source=="geckoterminal") {
            var searchNow=DateTimeOffset.UtcNow;
            var result=await Load(source,searchNow,network,page,token,query);
            return new((await ContractAddresses(result.Tokens.Where(t=>!Excluded(t)).ToArray(),token)).Select(WithLogo).ToArray(),[result.Status],searchNow,page,network);
        }
        if(source is not ("all" or "coinmarketcap"))return await Page(network,source,page,token);
        // All-source searches are split by the UI; never wait for unrelated feeds here.
        MarketSnapshot? baseline=null;
        var now=DateTimeOffset.UtcNow;
        try {
            async Task<JsonElement[]> Map(string suffix) {
                var key="cmc-map:"+suffix;
                if(cache.TryGetValue(key,out JsonElement[]? cached))return cached!;
                using var doc=await Json("https://pro-api.coinmarketcap.com/public-api/v1/cryptocurrency/map?"+suffix,token);
                if((Number(Child(doc.RootElement,"status"),"error_code")??0)!=0 || Child(doc.RootElement,"data").ValueKind!=JsonValueKind.Array)throw new InvalidDataException();
                var rows=Rows(Child(doc.RootElement,"data")).Select(r=>r.Clone()).ToArray();
                cache.Set(key,rows,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromMinutes(15),Size=1});return rows;
            }
            JsonElement[] directory=[];
            JsonElement[] exact=[];
            if(page==1 && Regex.IsMatch(query,"^[a-zA-Z0-9._-]{1,30}$")) {
                try { exact=await Map("symbol="+Uri.EscapeDataString(query.ToUpperInvariant())); }
                catch(Exception) when(!token.IsCancellationRequested) { }
            }
            // Return exact matches immediately. The next page starts the broader directory.
            var exactOnly=exact.Length>0;
            if(!exactOnly)directory=await Map($"listing_status=active,inactive,untracked&start={Math.Max(0,page-2L)*500+1}&limit=500&sort=id");
            var rows=exact.Concat(directory);
            var matches=rows.Where(r=>new[]{Text(r,"name"),Text(r,"symbol"),Text(r,"slug"),Text(Child(r,"platform"),"token_address")}.Any(v=>v.Contains(query,StringComparison.OrdinalIgnoreCase))).DistinctBy(r=>Number(r,"id"));
            var tokens=new List<MarketToken>();
            foreach(var row in matches) {
                if(PumpMetadata(row))continue;
                var id=Number(row,"id");var slug=Text(row,"slug");if(id is not >0 || !SafeId(slug))continue;
                var platform=Child(row,"platform");var chain=Chain(Text(platform,"slug"));
                if(chain=="")chain=id switch {1=>"bitcoin",1027=>"eth",5426=>"solana",1839=>"bsc",_=>"unknown"};
                if(network!="all"&&chain!=network)continue;
                tokens.Add(new("coinmarketcap",chain,Text(row,"name"),Text(row,"symbol",30),Text(platform,"token_address"),null,null,null,"https://coinmarketcap.com/currencies/"+slug+"/",Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{id}.png"),now,CoinMarketCapId:CmcId(row),MarketRank:CmcRank(row),ActiveMarket:CmcActive(row)));
            }
            var more=exactOnly||directory.Length==500;
            var status=new MarketSourceStatus("coinmarketcap","available",tokens.Count,more,"Official active, inactive and untracked listing directory. Exact symbols resolve directly; load more to search remaining directory pages. Unquoted listings show no invented price.",more?(page==1&&!exactOnly?3:page+1):null);
            return new((await ContractAddresses((baseline?.Tokens.Where(t=>t.Source!="coinmarketcap")??[]).Concat(tokens).Where(t=>!Excluded(t)).ToArray(),token)).Where(t=>network=="all"||t.Network==network).Select(WithLogo).ToArray(),(baseline?.Sources.Where(s=>s.Source!="coinmarketcap")??[]).Append(status).ToArray(),now,page,network);
        } catch(Exception) when(!token.IsCancellationRequested) {
            return new(baseline?.Tokens.Where(t=>t.Source!="coinmarketcap").ToArray()??[],(baseline?.Sources.Where(s=>s.Source!="coinmarketcap")??[]).Append(new MarketSourceStatus("coinmarketcap","unavailable",0,true,"CoinMarketCap directory unavailable or rate limited; retry this page.",page)).ToArray(),now,page,network);
        }
    }
    static bool PumpMetadata(JsonElement row) => Rows(Child(row,"tags")).Any(tag=>
        (tag.ValueKind==JsonValueKind.String?tag.GetString():Text(tag,"slug")) is "pump-fun" or "pumpfun" or "pump-fun-ecosystem") || Text(row,"launchpad") is "pumpfun" or "pump-fun" || Text(row,"slug") is "pump-fun" or "pumpfun";
    static bool Excluded(MarketToken item)=>item.Source=="pump" || (item.Network=="solana"&&item.Address.EndsWith("pump",StringComparison.Ordinal)) || item.Url.StartsWith("https://pump.fun/",StringComparison.OrdinalIgnoreCase);
    public Task<MarketSnapshot> Snapshot(CancellationToken token) => Page("all","all",1,token);
    public async Task<MarketSnapshot> Page(string network, string source, int page, CancellationToken token)
    {
        if(!SafeId(network) || (source!="all"&&!Sources.Contains(source)) || page<1 || page>10_000_000) throw new ArgumentException("Invalid market pagination.");
        // These sources expose global catalogs. Share one enriched page across network
        // filters instead of repeating upstream requests and contract verification.
        if(network!="all" && source is not ("all" or "geckoterminal")) {
            var global=await Page("all",source,page,token);
            var filtered=global.Tokens.Where(t=>t.Network==network).ToArray();
            return global with { Tokens=filtered, Network=network,
                Sources=global.Sources.Select(s=>s with {Count=filtered.Count(t=>t.Source==s.Source)}).ToArray() };
        }
        var key=$"feed:{network}:{source}:{page}";
        if(cache.TryGetValue(key,out MarketSnapshot? saved))return saved!;
        var requestLock=feedLocks[SHA256.HashData(Encoding.UTF8.GetBytes(key))[0]%feedLocks.Length];
        await requestLock.WaitAsync(token);
        try {
            if(cache.TryGetValue(key,out saved))return saved!;
            var now=DateTimeOffset.UtcNow;var selected=source=="all"?Sources:[source];
            var results=await Task.WhenAll(selected.Select(id=>Load(id,now,network,page,token)));
            var snapshot=new MarketSnapshot((await ContractAddresses(results.SelectMany(r=>r.Tokens).Where(t=>!Excluded(t)).ToArray(),token)).Where(t=>network=="all"||t.Network==network).Select(WithLogo).ToArray(),results.Select(r=>r.Status).ToArray(),now,page,network);
            cache.Set(key,snapshot,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(snapshot.Sources.Any(s=>s.Status=="unavailable")?10:30),Size=1});return snapshot;
        } finally {requestLock.Release();}
    }
    async Task<(MarketToken[] Tokens, MarketSourceStatus Status)> Load(string source, DateTimeOffset now, string networkFilter, int page, CancellationToken token,string query="")
    {
        try
        {
            if(source is "coinbase" or "binance"){
                var coverageText="Published spot listings with USD reference prices. Exchange listings do not establish chain deployments. Binance prices use actual Coinbase FX conversion, never an assumed stablecoin peg.";
                if(page>1)return([],new(source,"available",0,false,coverageText));
                var exchangeRows=(await ExchangeListings(source,token)).Where(t=>networkFilter=="all"||t.Network==networkFilter).ToArray();return(exchangeRows,new(source,"available",exchangeRows.Length,false,coverageText));
            }
            string? coverage=source switch {
                "bankr"=>"Bankr public feed exposes its latest 50 launches; historical pagination is not published.",
                "geckoterminal"=>geckoProKey is null?(networkFilter=="all"?"Global trending pools; choose a network for its pool directory. Public access ends at page 10.":"Network pool directory: public access ends at page 10. More pages require CoinGecko Analyst access."):"Pool directory; pagination depends on the configured CoinGecko plan.",
                "kraken"=>"Complete public asset catalog; Kraken does not publish chain assignments here. Network-filtered results exclude unclassified assets.",
                "coinmarketcap" when networkFilter!="all"=>"Paginated catalog filtered by primary network metadata; bridged deployments may not be listed.",
                _=>null };
            if((source is "bankr" or "kraken")&&page>1)return([],new(source,"available",0,false,coverage));
            if(source=="geckoterminal"&&page>10&&geckoProKey is null)return([],new(source,"limited",0,false,coverage));
            var geckoPath=query!=""?"search/pools":networkFilter=="all"?"networks/trending_pools":$"networks/{Uri.EscapeDataString(networkFilter)}/pools";
            var geckoRoot=geckoProKey is null?"https://api.geckoterminal.com/api/v2/":"https://pro-api.coingecko.com/api/v3/onchain/";
            var url = source switch {
                "coinmarketcap" => $"https://pro-api.coinmarketcap.com/public-api/v3/cryptocurrency/listings/latest?start={(page-1L)*100+1}&limit=100&convert=USD",
                "geckoterminal" => $"{geckoRoot}{geckoPath}?page={page}&include=base_token,quote_token,dex"+(query==""?"":"&query="+Uri.EscapeDataString(query)+(networkFilter=="all"?"":"&network="+Uri.EscapeDataString(networkFilter))),
                "bankr" => "https://api.bankr.bot/token-launches",
                "kraken" => "https://api.kraken.com/0/public/Assets",
                _ => throw new ArgumentException("Unknown market source.") };
            using var doc = await Json(url, token); var root = doc.RootElement;
            if (source == "coinmarketcap" && (Number(Child(root, "status"), "error_code") ?? 0) != 0) throw new InvalidDataException();
            if(source=="kraken") {
                var result=Child(root,"result");if(Rows(Child(root,"error")).Any()||result.ValueKind!=JsonValueKind.Object)throw new InvalidDataException();
                var assets=result.EnumerateObject().Select(pair=> { var symbol=Text(pair.Value,"altname",30);if(symbol=="")symbol=pair.Name;return new MarketToken(source,"unknown",Text(pair.Value,"display_name") is {Length:>0} title?title:symbol,symbol,"",null,null,null,"https://www.kraken.com/prices",KrakenLogo(symbol),now); }).ToArray();
                return(networkFilter=="all"?assets:[],new(source,"available",networkFilter=="all"?assets.Length:0,false,coverage));
            }
            var elements = source=="bankr"?Child(root,"launches"):Child(root,"data");
            if (elements.ValueKind != JsonValueKind.Array) throw new InvalidDataException();
            var included = Rows(Child(root, "included")).Where(r => Text(r,"type") == "token").ToDictionary(r => Text(r,"id"), r => Child(r,"attributes"));
            var tokens = new List<MarketToken>();
            foreach (var row in Rows(elements))
            {
                if(PumpMetadata(row))continue;
                if(source=="coinmarketcap")RememberCmcQuote(row);
                string network, name, symbol, address, link; string? image = null;long? cmcId=null; decimal? price = null, change = null, cap = null;
                if (source == "coinmarketcap")
                {
                    cmcId=CmcId(row);name = Text(row,"name"); symbol = Text(row,"symbol",30); var platform=Child(row,"platform"); network=Chain(Text(platform,"slug")); address=Text(platform,"token_address");
                    if (network == "") network = symbol switch { "BTC" => "bitcoin", "ETH" => "eth", "SOL" => "solana", "BNB" => "bsc", "AVAX" => "avax", "SUI" => "sui-network", "TON" => "ton", _ => "unknown" };
                    var quote=Child(row,"quote"); var usd=quote.ValueKind == JsonValueKind.Array ? Rows(quote).FirstOrDefault(q => Text(q,"symbol") == "USD") : Child(quote,"USD");
                    price=Number(usd,"price"); change=Number(usd,"percent_change_24h"); cap=Number(usd,"market_cap"); var slug=Text(row,"slug"); if(!SafeId(slug)) continue;
                    link="https://coinmarketcap.com/currencies/"+Uri.EscapeDataString(slug)+"/"; var id=Number(row,"id"); if(id is > 0) image=Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{id.Value.ToString(CultureInfo.InvariantCulture)}.png");
                }
                else if (source == "geckoterminal")
                {
                    var a=Child(row,"attributes"); var id=Text(row,"id"); var split=id.LastIndexOf('_'); network=split>0?id[..split]:"unknown";
                    var tokenId=Text(Child(Child(Child(row,"relationships"),"base_token"),"data"),"id"); included.TryGetValue(tokenId,out var metadata);if(PumpMetadata(metadata))continue;
                    name=Text(metadata,"name"); symbol=Text(metadata,"symbol",30); address=Text(metadata,"address"); if(name=="") name=Text(a,"name");
                    price=Number(a,"base_token_price_usd"); change=Number(Child(a,"price_change_percentage"),"h24"); cap=Number(a,"market_cap_usd"); var pool=Text(a,"address"); if(!SafeId(network)||!SafeId(pool)) continue;
                    link=$"https://www.geckoterminal.com/{Uri.EscapeDataString(network)}/pools/{Uri.EscapeDataString(pool)}"; image=Icon(Text(metadata,"image_url",1024));
                }
                else if (source == "bankr")
                {
                    if(Text(row,"status")!="deployed")continue; name=Text(row,"tokenName"); symbol=Text(row,"tokenSymbol",30); address=Text(row,"tokenAddress"); network=Chain(Text(row,"chain")); link="https://bankr.bot/launches"; image=Icon(Text(row,"imageUri",2048));
                    var metadataUri=NormalizeIpfs(Text(row,"metadataUri",2048));
                    if(Uri.TryCreate(metadataUri,UriKind.Absolute,out var metadataUrl)&&metadataUrl.Scheme=="https"&&metadataUrl.Host=="ipfs.filebase.io"&&metadataUrl.IsDefaultPort&&metadataUrl.UserInfo==""&&Regex.IsMatch(metadataUrl.AbsolutePath,"^/ipfs/[a-zA-Z0-9]+$"))
                        logoRegistry.Set("metadata:"+network+":"+address,metadataUri,new MemoryCacheEntryOptions{SlidingExpiration=TimeSpan.FromHours(24),Size=1});
                }
                else throw new InvalidDataException();
                if(name==""||!SafeId(network))continue;
                tokens.Add(new(source,network,name,symbol,address,price is >=0?price:null,change,cap is >=0?cap:null,link,image,now,CoinMarketCapId:cmcId,MarketRank:source=="coinmarketcap"?CmcRank(row):null,ActiveMarket:source=="coinmarketcap"?CmcActive(row):null));
                if(source=="geckoterminal") {
                    var quoteId=Text(Child(Child(Child(row,"relationships"),"quote_token"),"data"),"id");
                    if(included.TryGetValue(quoteId,out var metadata)) {var quoteName=Text(metadata,"name");var quoteAddress=Text(metadata,"address");if(quoteName!=""&&quoteAddress!="")tokens.Add(new(source,network,quoteName,Text(metadata,"symbol",30),quoteAddress,Number(Child(row,"attributes"),"quote_token_price_usd"),null,null,link,Icon(Text(metadata,"image_url",1024)),now));}
                }
            }
            var rawCount=elements.GetArrayLength();
            var hasMore=source switch {"coinmarketcap"=>rawCount==100,"geckoterminal"=>rawCount==20&&(geckoProKey is not null||page<10),_=>false};
            var contractQuery=Regex.IsMatch(query,@"^(0x[0-9a-fA-F]{40}|[1-9A-HJ-NP-Za-km-z]{32,44})$");
            if(contractQuery)tokens=tokens.Where(t=>string.Equals(t.Address,query,query.StartsWith("0x",StringComparison.OrdinalIgnoreCase)?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal)).ToList();
            if(query!=""&&source=="geckoterminal")coverage="Contract/name search across indexed DEX pools; an indexed pool is not a guarantee of wallet or trading support.";
            var list=tokens.Where(t=>!Excluded(t)).Where(t=>networkFilter=="all"||t.Network==networkFilter).DistinctBy(t => (t.Source,t.Network,Identity:t.Address==""?t.Url:t.Address,t.Symbol)).ToArray();
            return(list,new(source,source=="geckoterminal"&&page==10&&rawCount==20&&geckoProKey is null?"limited":"available",list.Length,hasMore,coverage,hasMore?page+1:null));
        }
        catch(HttpRequestException error) when(error.StatusCode==System.Net.HttpStatusCode.NotFound&&networkFilter!="all") {return([],new(source,"not-applicable",0,false,"Network is not exposed by this source's public directory."));}
        catch(Exception) when(!token.IsCancellationRequested) { return ([],new(source,"unavailable",0,true,"Source request failed or was rate limited. Retry this page later.",page)); }
    }
    // Address identity is (network, contract), never a symbol/name match.
    static StringComparison ContractComparison(string address)=>address.StartsWith("0x",StringComparison.OrdinalIgnoreCase)&&!address.Contains("::")?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
    static string ContractKey(string network,string address)=>network+":"+(ContractComparison(address)==StringComparison.OrdinalIgnoreCase?address.ToLowerInvariant():address);
    static bool NativeListing(MarketToken item)=>item.Address==""&&item.Source=="coinmarketcap"&&new[]{"bitcoin","ethereum","solana","bnb","litecoin","dogecoin","xrp","cardano","polkadot","stellar"}.Contains(new Uri(item.Url).AbsolutePath.Split('/',StringSplitOptions.RemoveEmptyEntries).Last());
    async Task<MarketToken[]> ContractAddresses(MarketToken[] items,CancellationToken token)
    {
        if(items.Length==0)return items;
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);budget.CancelAfter(TimeSpan.FromSeconds(4));
        // Resolve missing CMC contracts by the exact source slug, batching requests.
        var missing=items.Where(t=>t.Source=="coinmarketcap"&&t.Address==""&&!NativeListing(t))
            .Select(t=>new Uri(t.Url).AbsolutePath.Split('/',StringSplitOptions.RemoveEmptyEntries).Last())
            .Where(SafeId).Distinct().ToArray();
        var metadata=new Dictionary<string,JsonElement>(StringComparer.Ordinal);
        foreach(var batch in missing.Chunk(50)) {
            try {
                var root=await CoinJson("https://pro-api.coinmarketcap.com/public-api/v2/cryptocurrency/info?slug="+Uri.EscapeDataString(string.Join(",",batch)),900,budget.Token);
                var data=Child(root,"data");
                if(data.ValueKind==JsonValueKind.Object)foreach(var entry in data.EnumerateObject()) {
                    var slug=Text(entry.Value,"slug");if(batch.Contains(slug))metadata[slug]=entry.Value;
                }
            }catch(Exception)when(!token.IsCancellationRequested){}
        }
        var expanded=new List<MarketToken>();
        foreach(var item in items) {
            if(item.Source=="coinmarketcap"&&item.Address==""&&!NativeListing(item)&&metadata.TryGetValue(new Uri(item.Url).AbsolutePath.Split('/',StringSplitOptions.RemoveEmptyEntries).Last(),out var info)) {
                var contracts=Rows(Child(info,"contract_address")).Select(c=>(Network:Chain(Text(Child(Child(c,"platform"),"coin"),"slug")),Address:Text(c,"contract_address")))
                    .Where(c=>c.Network!="unknown"&&SafeId(c.Network)&&SafeId(c.Address)&&(item.Network=="unknown"||item.Network==c.Network)).Distinct().ToArray();
                if(contracts.Length>0){expanded.AddRange(contracts.Select(c=>item with{Network=c.Network,Address=c.Address}));continue;}
            }
            expanded.Add(item);
        }
        if(!expanded.Any(t=>t.Address!=""))return expanded.ToArray();
        HashSet<string>? registry=null;
        Dictionary<string,string>? projects=null;
        await contractLock.WaitAsync(token);
        try {
            if(!cache.TryGetValue("contract-directory",out registry)&&!cache.TryGetValue("contract-directory-failed",out bool _)) {
                try {
                    var directory=await GeckoDirectory().WaitAsync(budget.Token);
                    registry=new HashSet<string>(StringComparer.Ordinal);projects=new Dictionary<string,string>(StringComparer.Ordinal);
                    foreach(var row in directory) {
                        var platforms=Child(row,"platforms");if(platforms.ValueKind!=JsonValueKind.Object)continue;
                        foreach(var platform in platforms.EnumerateObject())if(platform.Value.ValueKind==JsonValueKind.String&&platform.Value.GetString() is {Length:>0} address&&SafeId(address)) {
                            var identity=ContractKey(Chain(platform.Name),address)+":"+Text(row,"name").ToLowerInvariant()+":"+Text(row,"symbol").ToLowerInvariant();
                            registry.Add(identity);if(SafeId(Text(row,"id")))projects[identity]="coingecko:"+Text(row,"id");
                        }
                    }
                    cache.Set("contract-projects",projects,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromHours(1),Size=1});
                    cache.Set("contract-directory",registry,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromHours(1),Size=1});
                }catch(Exception)when(!token.IsCancellationRequested){cache.Set("contract-directory-failed",true,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromMinutes(1),Size=1});}
            }
        }finally{contractLock.Release();}
        cache.TryGetValue("contract-projects",out projects);
        return expanded.Select(item=>item with {
            ProjectId=projects?.GetValueOrDefault(ContractKey(item.Network,item.Address)+":"+item.Name.ToLowerInvariant()+":"+item.Symbol.ToLowerInvariant()),
            ContractStatus=item.Address==""?"unavailable":registry?.Contains(ContractKey(item.Network,item.Address)+":"+item.Name.ToLowerInvariant()+":"+item.Symbol.ToLowerInvariant())==true?"confirmed":"source-reported",
            ContractSource=item.Address==""?null:registry?.Contains(ContractKey(item.Network,item.Address)+":"+item.Name.ToLowerInvariant()+":"+item.Symbol.ToLowerInvariant())==true?"coingecko":item.Source
        }).Where(item=>!Excluded(item)).DistinctBy(item=>new{item.Source,item.Network,item.Address,item.Url,item.Symbol}).ToArray();
    }
    string? KrakenLogo(string symbol)
    {
        // Explicit Kraken native-asset identifiers mapped to stable CMC IDs.
        var id=symbol switch {"XBT"=>1,"ETH"=>1027,"SOL"=>5426,"LTC"=>2,"XDG"=>74,"XRP"=>52,"ADA"=>2010,"DOT"=>6636,"XLM"=>512,_=>0};
        return id==0?null:Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{id}.png");
    }
    MarketToken WithLogo(MarketToken item)
    {
        if(item.Source=="coinmarketcap"&&item.CoinMarketCapId is >0&&item.Address!=""&&item.Network!="unknown")
            logoRegistry.Set("cmc-contract:"+ContractKey(item.Network,item.Address),item.CoinMarketCapId.Value,new MemoryCacheEntryOptions{SlidingExpiration=TimeSpan.FromHours(1),Size=1});
        var detailKey=Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new[]{item.Source,item.Network,item.Address,item.Url,item.Symbol}))));
        item=item with{DetailKey=detailKey};
        logoRegistry.Set("detail:"+detailKey,item,new MemoryCacheEntryOptions{SlidingExpiration=TimeSpan.FromHours(24),Size=1});
        if(item.Icon is not null || item.Network=="unknown" || !SafeId(item.Network) || !Regex.IsMatch(item.Address,@"^[a-zA-Z0-9_:\-]{1,160}$"))return item;
        var key=Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("token:"+item.Network+":"+item.Address)));
        logoRegistry.Set("token:"+key,item,new MemoryCacheEntryOptions{SlidingExpiration=TimeSpan.FromHours(24),Size=1});
        return item with {Icon="/market/icons/"+key};
    }
    public async Task<MarketIcon?> Image(string key, CancellationToken token)
    {
        if(!Regex.IsMatch(key,"^[a-f0-9]{64}$"))return null;
        if(imageCache.TryGetValue("icon:"+key,out MarketIcon? saved))return saved;
        if(imageCache.TryGetValue("missing-icon:"+key,out bool _))return null;
        var gate=logoLocks[Convert.ToByte(key[..2],16)%logoLocks.Length];await gate.WaitAsync(token);
        try {
            if(imageCache.TryGetValue("icon:"+key,out saved))return saved;
            if(imageCache.TryGetValue("missing-icon:"+key,out bool _))return null;
            if(logoRegistry.TryGetValue("local:"+key,out string? localLogo)&&localLogo is not null){
                var relative=Path.Combine("wwwroot","images","networks",localLogo);var local=File.Exists(relative)?relative:Path.Combine("components","account-authentication-host",relative);
                if(File.Exists(local)){
                    var bytes=await File.ReadAllBytesAsync(local,token);var type=Path.GetExtension(local) switch{".png"=>"image/png",".jpeg"=>"image/jpeg",".webp"=>"image/webp",".gif"=>"image/gif",_=>""};
                    if(bytes.Length<=2_000_000&&IsRaster(bytes,type)){var image=new MarketIcon(bytes,type);imageCache.Set("icon:"+key,image,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromHours(6),Size=Math.Max(1,bytes.Length)});return image;}
                }
            }
            logoRegistry.TryGetValue("url:"+key,out string? url);
            if(url is null && logoRegistry.TryGetValue("token:"+key,out MarketToken? item) && item is not null) {
                if(logoRegistry.TryGetValue("metadata:"+item.Network+":"+item.Address,out string? metadataUri)&&metadataUri is not null) {
                    try {using var metadata=await Json(metadataUri,token);var path=Icon(Text(metadata.RootElement,"image",2048));if(path is not null)logoRegistry.TryGetValue("url:"+path.Split('/').Last(),out url);}
                    catch(Exception) when(!token.IsCancellationRequested) { }
                }
                if(url is null) {
                    try{
                        using var lookup=CancellationTokenSource.CreateLinkedTokenSource(token);lookup.CancelAfter(TimeSpan.FromSeconds(2));
                        using var doc=await Json($"https://api.geckoterminal.com/api/v2/networks/{Uri.EscapeDataString(item.Network)}/tokens/{Uri.EscapeDataString(item.Address)}/info",lookup.Token);
                        var attributes=Child(Child(doc.RootElement,"data"),"attributes");
                        var address=Text(attributes,"address");var comparison=ContractComparison(item.Address);
                        if(string.Equals(address,item.Address,comparison)) {
                            var path=Icon(Text(attributes,"image_url",2048));
                            if(path is not null)logoRegistry.TryGetValue("url:"+path.Split('/').Last(),out url);
                        }
                    }catch(Exception)when(!token.IsCancellationRequested){}
                }
                if(url is null&&item.ProjectId?.StartsWith("coingecko:",StringComparison.Ordinal)==true){
                    var id=item.ProjectId[10..];
                    if(SafeId(id)){
                        var root=geckoProKey is null?"https://api.coingecko.com/api/v3":"https://pro-api.coingecko.com/api/v3";
                        var result=await CoinJson(root+"/search?query="+Uri.EscapeDataString(item.Symbol),900,token);
                        var coin=Rows(Child(result,"coins")).FirstOrDefault(row=>Text(row,"id")==id);
                        var path=Icon(Text(coin,"large",2048));if(path is not null)logoRegistry.TryGetValue("url:"+path.Split('/').Last(),out url);
                    }
                }
            }
            if(url is not null) {
                var uri=new Uri(url);
                if(uri.Host=="raw.githubusercontent.com"){
                    var chain=uri.AbsolutePath.Split('/')[5];
                    var relative=Path.Combine("wwwroot","images","networks",chain+".png");
                    var local=File.Exists(relative)?relative:Path.Combine("components","account-authentication-host",relative);
                    if(File.Exists(local)){
                        var bytes=await File.ReadAllBytesAsync(local,token);
                        if(bytes.Length<=2_000_000&&IsRaster(bytes,"image/png")){var image=new MarketIcon(bytes,"image/png");imageCache.Set("icon:"+key,image,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromHours(6),Size=Math.Max(1,bytes.Length)});return image;}
                    }
                }
                using var imageRequest=new HttpRequestMessage(HttpMethod.Get,url);
                imageRequest.Headers.UserAgent.ParseAdd("I-Mortal/1.0");imageRequest.Headers.Accept.ParseAdd("image/png,image/webp,image/jpeg,image/gif");
                using var response=await client.SendAsync(imageRequest,HttpCompletionOption.ResponseHeadersRead,token);
                var type=response.Content.Headers.ContentType?.MediaType;
                if(response.IsSuccessStatusCode && type is "image/png" or "image/jpeg" or "image/webp" or "image/gif") {
                    await response.Content.LoadIntoBufferAsync(2_000_000,token);
                    var bytes=await response.Content.ReadAsByteArrayAsync(token);
                    if(IsRaster(bytes,type!)) {
                        var image=new MarketIcon(bytes,type!);imageCache.Set("icon:"+key,image,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromHours(6),Size=Math.Max(1,bytes.Length)});return image;
                    }
                }
            }
        } catch(Exception) when(!token.IsCancellationRequested) { }
        finally {gate.Release();}
        imageCache.Set("missing-icon:"+key,true,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(10),Size=1});return null;
    }
    static bool IsRaster(byte[] bytes,string type) => type switch {
        "image/png"=>bytes.AsSpan().StartsWith(new byte[]{137,80,78,71,13,10,26,10}),
        "image/jpeg"=>bytes.Length>=3&&bytes[0]==255&&bytes[1]==216&&bytes[2]==255,
        "image/gif"=>bytes.AsSpan().StartsWith("GIF87a"u8)||bytes.AsSpan().StartsWith("GIF89a"u8),
        "image/webp"=>bytes.Length>=12&&bytes.AsSpan(0,4).SequenceEqual("RIFF"u8)&&bytes.AsSpan(8,4).SequenceEqual("WEBP"u8),_=>false};
    public void Dispose(){foreach(var gate in statisticsLocks)gate.Dispose();foreach(var gate in detailLocks)gate.Dispose();historyCache.Dispose();foreach(var gate in historyLocks)gate.Dispose();imageCache.Dispose();cache.Dispose();logoRegistry.Dispose();foreach(var gate in logoLocks)gate.Dispose();foreach(var gate in feedLocks)gate.Dispose();foreach(var gate in priceLocks)gate.Dispose();networkLock.Dispose();contractLock.Dispose();}
}
