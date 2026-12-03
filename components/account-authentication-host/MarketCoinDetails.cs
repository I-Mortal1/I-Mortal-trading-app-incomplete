using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Caching.Memory;

public sealed record MarketPrice(string Network,string Address,string Symbol,decimal PriceUsd,string Source,DateTimeOffset ObservedAt);
public sealed record CoinPoint(long At, decimal Price);
public sealed record CoinLink(string Label,string Url);
public sealed record CoinNetwork(string Id,string Name,string? Icon,string Address);
public sealed record CoinDetail(MarketToken Token,string Range,decimal? PriceUsd,decimal? MarketCapUsd,
    decimal? FullyDilutedValuationUsd,decimal? Volume24hUsd,decimal? High52wUsd,decimal? Low52wUsd,
    CoinPoint[] Prices,CoinNetwork[] Networks,CoinLink[] Links,string Description,string ChartSource,
    string[] Notes,DateTimeOffset ObservedAt);

public sealed partial class MarketFeed
{
    readonly SemaphoreSlim[] detailLocks=Enumerable.Range(0,64).Select(_=>new SemaphoreSlim(1)).ToArray();
    public async Task<MarketPrice?> Price(string network,string address,string symbol,CancellationToken token)
    {
        network=Chain(network);address=address=="ETH"?"":address;
        if(!SafeId(network)||network is "all" or "unknown"||address.Length>160||symbol.Length>30||address!=""&&!SafeId(address))throw new ArgumentException("Invalid asset identity.");
        if(address.StartsWith("0x"))address=address.ToLowerInvariant();
        var key="market-price:"+network+":"+address+":"+(address==""?symbol:"");
        var gate=priceLocks[System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(key))[0]];
        await gate.WaitAsync(token);
        try {
            if(cache.TryGetValue(key,out MarketPrice? saved)&&saved is not null&&saved.ObservedAt>=DateTimeOffset.UtcNow.AddSeconds(-90))return saved with {Symbol=symbol};
            if(cache.TryGetValue(key+":unavailable",out bool _))return null;
            using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);budget.CancelAfter(TimeSpan.FromSeconds(3));
            MarketPrice? result=null;
            try {result=await LoadPrice(network,address,symbol,budget.Token);}catch(Exception)when(!token.IsCancellationRequested){}
            if(result is not null)cache.Set(key,result,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(20),Size=1});
            else cache.Set(key+":unavailable",true,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(2),Size=1});
            return result;
        }finally{gate.Release();}
    }
    async Task<MarketPrice?> LoadPrice(string network,string address,string symbol,CancellationToken token)
    {
        decimal? value=null;var observed=DateTimeOffset.UtcNow;string source="";
        if(address=="") {
            var native=(network,symbol) switch {("eth","ETH")=>("ethereum","ETHUSD","XETHZUSD"),("bitcoin","BTC")=>("bitcoin","XBTUSD","XXBTZUSD"),("solana","SOL")=>("solana","SOLUSD","SOLUSD"),_=>("","","")};
            if(native.Item1=="")return null;
            try {
                using var first=CancellationTokenSource.CreateLinkedTokenSource(token);first.CancelAfter(TimeSpan.FromMilliseconds(1200));
                using var doc=await Json("https://api.coingecko.com/api/v3/simple/price?ids="+native.Item1+"&vs_currencies=usd&include_last_updated_at=true",first.Token);
                var row=Child(doc.RootElement,native.Item1);var updated=Number(row,"last_updated_at");
                if(updated is not null){observed=DateTimeOffset.FromUnixTimeSeconds((long)updated.Value);if(observed>=DateTimeOffset.UtcNow.AddSeconds(-90)&&observed<=DateTimeOffset.UtcNow.AddSeconds(5))value=Number(row,"usd");}
                source="coingecko";
            }catch(Exception)when(!token.IsCancellationRequested){}
            if(value is not >0){
                using var doc=await Json("https://api.kraken.com/0/public/Ticker?pair="+native.Item2,token);
                if(Rows(Child(doc.RootElement,"error")).Any())return null;
                var result=Child(doc.RootElement,"result");var row=Child(result,native.Item3);
                var last=Rows(Child(row,"c")).FirstOrDefault();
                if(last.ValueKind==JsonValueKind.String&&decimal.TryParse(last.GetString(),NumberStyles.Float,CultureInfo.InvariantCulture,out var parsed))value=parsed;
                observed=DateTimeOffset.UtcNow;source="kraken";
            }
        }else {
            using var race=CancellationTokenSource.CreateLinkedTokenSource(token);
            var attempts=new List<Task<MarketPrice?>>{ContractGeckoPrice(network,address,symbol,race.Token),ContractCmcPrice(network,address,symbol,race.Token),ContractDexPrice(network,address,symbol,race.Token)};
            while(attempts.Count>0){
                var completed=await Task.WhenAny(attempts);attempts.Remove(completed);var quote=await completed;
                if(quote is not null){race.Cancel();return quote;}
            }
            return null;
        }
        return value is >0?new MarketPrice(network,address,symbol,value.Value,source,observed):null;
    }
    async Task<MarketPrice?> ContractGeckoPrice(string network,string address,string symbol,CancellationToken token)
    {
        try {
            var root=geckoProKey is null?"https://api.geckoterminal.com/api/v2/":"https://pro-api.coingecko.com/api/v3/onchain/";
            using var doc=await Json(root+"networks/"+Uri.EscapeDataString(network)+"/tokens/"+Uri.EscapeDataString(address),token);
            var row=Child(Child(doc.RootElement,"data"),"attributes");
            if(!string.Equals(Text(row,"address"),address,address.StartsWith("0x")?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))return null;
            var price=Number(row,"price_usd");if(price is >0)return new MarketPrice(network,address,symbol,price.Value,"geckoterminal",DateTimeOffset.UtcNow);
            // New tokens may have a priced pool before the aggregate token quote exists.
            var pools=Rows(Child(Child(Child(Child(doc.RootElement,"data"),"relationships"),"top_pools"),"data"));
            foreach(var pool in pools.Take(2)){
                var id=Text(pool,"id");var prefix=network+"_";if(!id.StartsWith(prefix,StringComparison.Ordinal)||!SafeId(id[prefix.Length..]))continue;
                try {
                    var rootPool=await CoinJson(root+"networks/"+Uri.EscapeDataString(network)+"/pools/"+Uri.EscapeDataString(id[prefix.Length..])+"?include=base_token,quote_token",20,token);
                    var data=Child(rootPool,"data");var attrs=Child(data,"attributes");var relationships=Child(data,"relationships");
                    if(Text(data,"id")!=id)continue;
                    var baseId=Text(Child(Child(relationships,"base_token"),"data"),"id");var quoteId=Text(Child(Child(relationships,"quote_token"),"data"),"id");
                    bool Matches(string value)=>value.StartsWith(prefix,StringComparison.Ordinal)&&AssetAddress(value[prefix.Length..])==AssetAddress(address);
                    price=Matches(baseId)?Number(attrs,"base_token_price_usd"):Matches(quoteId)?Number(attrs,"quote_token_price_usd"):null;
                    if(price is >0)return new MarketPrice(network,address,symbol,price.Value,"geckoterminal-pool",DateTimeOffset.UtcNow);
                }catch(Exception)when(!token.IsCancellationRequested){}
            }
            return null;
        }catch(Exception){return null;}
    }
    async Task<MarketPrice?> ContractCmcPrice(string network,string address,string symbol,CancellationToken token)
    {
        try {
            var metadata=await CoinJson("https://pro-api.coinmarketcap.com/public-api/v2/cryptocurrency/info?address="+Uri.EscapeDataString(address),900,token);
            var data=Child(metadata,"data");if(data.ValueKind!=JsonValueKind.Object)return null;
            bool Match(JsonElement entry)=>Chain(Text(Child(Child(entry,"platform"),"coin"),"slug"))==network&&AssetAddress(Text(entry,"contract_address"))==AssetAddress(address);
            var infos=data.EnumerateObject().SelectMany(entry=>entry.Value.ValueKind==JsonValueKind.Array?Rows(entry.Value):new[]{entry.Value});
            var info=infos.FirstOrDefault(row=>Rows(Child(row,"contract_address")).Any(Match)||(Chain(Text(Child(row,"platform"),"slug"))==network&&AssetAddress(Text(Child(row,"platform"),"token_address"))==AssetAddress(address)));
            var id=Number(info,"id");if(id is not >0)return null;
            var response=await CoinJson("https://pro-api.coinmarketcap.com/public-api/v2/simple/price?id="+id.Value.ToString(CultureInfo.InvariantCulture)+"&convert=USD&include_last_updated=true",20,token);
            var coin=Rows(Child(response,"data")).FirstOrDefault(row=>Number(row,"id")==id);
            var usd=Rows(Child(coin,"quotes")).FirstOrDefault(row=>Text(row,"symbol")=="USD");var price=Number(usd,"price");
            if(!DateTimeOffset.TryParse(Text(usd,"last_updated"),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var updated)||!FreshPrice(price,updated))return null;
            return new MarketPrice(network,address,symbol,price!.Value,"coinmarketcap",updated);
        }catch(Exception){return null;}
    }
    async Task<MarketPrice?> ContractDexPrice(string network,string address,string symbol,CancellationToken token)
    {
        try {
            var chain=network switch{"eth"=>"ethereum","polygon_pos"=>"polygon","avax"=>"avalanche",_=>network};
            var root=await CoinJson("https://api.dexscreener.com/tokens/v1/"+Uri.EscapeDataString(chain)+"/"+Uri.EscapeDataString(address),20,token);
            if(root.ValueKind!=JsonValueKind.Array)return null;
            var pair=Rows(root).Where(row=>Text(row,"chainId")==chain&&AssetAddress(Text(Child(row,"baseToken"),"address"))==AssetAddress(address)&&Number(row,"priceUsd") is >0&&Number(Child(row,"liquidity"),"usd") is >0).OrderByDescending(row=>Number(Child(row,"liquidity"),"usd")).FirstOrDefault();
            var price=Number(pair,"priceUsd");return price is >0?new MarketPrice(network,address,symbol,price.Value,"dexscreener",DateTimeOffset.UtcNow):null;
        }catch(Exception){return null;}
    }
    // Holdings must resolve an exact verified deployment, never a ticker match.
    public MarketToken? PositionToken(string key)
    {
        if(!HasCoin(key)||!logoRegistry.TryGetValue("detail:"+key,out MarketToken? item)||item is null)return null;
        if(item.Address!="")return item.ContractStatus=="confirmed"?item:null;
        return NativeNetwork(NativeCmcId(item))==item.Network?item:null;
    }
    public bool HasCoin(string key)=>key is not null&&Regex.IsMatch(key,"^[a-f0-9]{64}$")&&logoRegistry.TryGetValue("detail:"+key,out MarketToken? _);
    static string? PublicLink(string value)
    {
        if(!Uri.TryCreate(value,UriKind.Absolute,out var uri)||uri.Scheme!="https"||!uri.IsDefaultPort||uri.UserInfo!=""||Uri.CheckHostName(uri.Host)!=UriHostNameType.Dns||uri.Host=="localhost"||uri.Host.EndsWith(".localhost")||value.Length>2048)return null;
        return uri.AbsoluteUri;
    }
    static string FirstLink(JsonElement value)=>Rows(value).Where(v=>v.ValueKind==JsonValueKind.String).Select(v=>v.GetString()??"").FirstOrDefault(v=>PublicLink(v)!=null)??"";
    async Task<JsonElement> CoinJson(string url,int seconds,CancellationToken token)
    {
        var key="coin-json:"+url;
        if(cache.TryGetValue(key,out JsonElement saved))return saved;
        if(cache.TryGetValue("coin-json-failed:"+url,out bool _))throw new InvalidDataException("Provider data temporarily unavailable.");
        try {
            using var doc=await Json(url,token);var root=doc.RootElement;
            if((Number(Child(root,"status"),"error_code")??0)!=0)throw new InvalidDataException("Market data unavailable.");
            var copy=root.Clone();cache.Set(key,copy,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(seconds),Size=1});return copy;
        }catch(Exception error)when(!token.IsCancellationRequested){var unavailable=error is HttpRequestException http&&http.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden;cache.Set("coin-json-failed:"+url,true,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(unavailable?900:30),Size=1});throw;}
    }
    public async Task<CoinDetail?> Coin(string key,string range,CancellationToken token)
    {
        if(!new[]{"1h","1d","1w","1m","1y","all"}.Contains(range))throw new ArgumentException("Invalid chart range.");
        if(!HasCoin(key)||!logoRegistry.TryGetValue("detail:"+key,out MarketToken? item)||item is null)return null;
        var cacheKey="coin-detail:"+key+":"+range;
        if(cache.TryGetValue(cacheKey,out CoinDetail? saved))return saved;
        var gate=detailLocks[Convert.ToByte(key[..2],16)%detailLocks.Length];await gate.WaitAsync(token);
        try {
            if(cache.TryGetValue(cacheKey,out saved))return saved;
            using var metadataBudget=CancellationTokenSource.CreateLinkedTokenSource(token);metadataBudget.CancelAfter(TimeSpan.FromSeconds(6));var metadataToken=metadataBudget.Token;
            var statisticsTask=Statistics(key,token);var historyTask=History(key,range,token);
            var notes=new List<string>();var links=new List<CoinLink>();var networks=new List<CoinNetwork>();
            var knownNetworks=cache.TryGetValue("networks",out MarketNetwork[]? catalog)?catalog:[];
            void AddNetwork(string id,string name,string address){if(id==""||id=="unknown")return;var known=knownNetworks?.FirstOrDefault(n=>n.Id==id);networks.Add(new(id,known?.Name??name,known?.Icon??NetworkArtwork(id),address));}
            void AddLink(string label,string url){var safe=PublicLink(url);if(safe is not null)links.Add(new(label,safe));}
            AddNetwork(item.Network=="unknown"?NativeNetwork(NativeCmcId(item)):item.Network,item.Network,item.Address);
            decimal? price=item.PriceUsd,cap=item.MarketCapUsd,fdv=null,volume=null,high52=null,low52=null;
            var cgRoot=geckoProKey is null?"https://api.coingecko.com/api/v3":"https://pro-api.coingecko.com/api/v3";
            string description="",cgId=GeckoId(item),pool="";var chartSource="";var points=new List<CoinPoint>();
            if(item.Source=="coinmarketcap") {
                try {
                    var slug=new Uri(item.Url).AbsolutePath.Split('/',StringSplitOptions.RemoveEmptyEntries).Last();if(!SafeId(slug))throw new InvalidDataException();
                    var root=await CoinJson("https://pro-api.coinmarketcap.com/public-api/v2/cryptocurrency/info?slug="+Uri.EscapeDataString(slug),900,metadataToken);
                    var data=Child(root,"data");var info=data.ValueKind==JsonValueKind.Object?data.EnumerateObject().Select(p=>p.Value).FirstOrDefault(v=>Text(v,"slug")==slug):default;
                    if(info.ValueKind!=JsonValueKind.Object)throw new InvalidDataException();
                    description=Text(info,"description",6000);var urls=Child(info,"urls");foreach(var entry in new[]{("Explorer","explorer"),("Website","website"),("Twitter","twitter")})AddLink(entry.Item1,FirstLink(Child(urls,entry.Item2)));
                    foreach(var contract in Rows(Child(info,"contract_address"))){var platform=Child(contract,"platform");var chain=Chain(Text(Child(platform,"coin"),"slug"));AddNetwork(chain,Text(platform,"name"),Text(contract,"contract_address"));}
                    var id=Number(info,"id");cgId=id switch{1=>"bitcoin",1027=>"ethereum",5426=>"solana",1839=>"binancecoin",_=>cgId};
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("CoinMarketCap metadata unavailable; retry later.");}
            }
            else if(item.Source=="kraken")cgId=item.Symbol switch{"XBT"=>"bitcoin","ETH"=>"ethereum","SOL"=>"solana","LTC"=>"litecoin","XDG"=>"dogecoin","XRP"=>"ripple",_=>""};
            JsonElement cg=default;
            if(cgId!="") {try{cg=await CoinJson($"{cgRoot}/coins/{cgId}?localization=false&tickers=false&community_data=false&developer_data=false",60,metadataToken);}catch(Exception)when(!token.IsCancellationRequested){notes.Add("CoinGecko token metadata unavailable.");}}
            else if(item.Address!=""&&SafeId(item.Address)&&SafeId(item.Network)&&item.Network!="unknown") {
                // Network and exact contract identify the coin; never match by symbol.
                var platform=item.Network switch{"eth"=>"ethereum","bsc"=>"binance-smart-chain","polygon_pos"=>"polygon-pos","arbitrum"=>"arbitrum-one","optimism"=>"optimistic-ethereum","avax"=>"avalanche",_=>item.Network};
                try{cg=await CoinJson($"{cgRoot}/coins/{Uri.EscapeDataString(platform)}/contract/{Uri.EscapeDataString(item.Address)}",60,metadataToken);var address=Text(Child(cg,"platforms"),platform);if(!string.Equals(address,item.Address,item.Address.StartsWith("0x")?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))cg=default;else cgId=Text(cg,"id");}catch(Exception)when(!token.IsCancellationRequested){}
                if(cgId==""){
                    try{
                        var root=await CoinJson($"https://api.geckoterminal.com/api/v2/networks/{Uri.EscapeDataString(item.Network)}/tokens/{Uri.EscapeDataString(item.Address)}?include=top_pools",30,metadataToken);var data=Child(root,"data");var attrs=Child(data,"attributes");
                        if(!string.Equals(Text(attrs,"address"),item.Address,item.Address.StartsWith("0x")?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))throw new InvalidDataException();
                        price=Number(attrs,"price_usd")??price;cap=Number(attrs,"market_cap_usd")??cap;fdv=Number(attrs,"fdv_usd");volume=Number(Child(attrs,"volume_usd"),"h24");
                        var poolId=Text(Rows(Child(Child(Child(data,"relationships"),"top_pools"),"data")).FirstOrDefault(),"id");var prefix=item.Network+"_";if(poolId.StartsWith(prefix)&&SafeId(poolId[prefix.Length..]))pool=poolId[prefix.Length..];
                        var infoRoot=await CoinJson($"https://api.geckoterminal.com/api/v2/networks/{Uri.EscapeDataString(item.Network)}/tokens/{Uri.EscapeDataString(item.Address)}/info",900,metadataToken);var info=Child(Child(infoRoot,"data"),"attributes");if(string.Equals(Text(info,"address"),item.Address,item.Address.StartsWith("0x")?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal)){description=Text(info,"description",6000);AddLink("Website",FirstLink(Child(info,"websites")));var twitter=Text(info,"twitter_handle");if(Regex.IsMatch(twitter,"^[a-zA-Z0-9_]{1,15}$"))AddLink("Twitter","https://x.com/"+twitter);}
                    }catch(Exception)when(!token.IsCancellationRequested){notes.Add("Contract market metadata unavailable.");}
                }
            }
            if(cg.ValueKind==JsonValueKind.Object&&(Text(cg,"id")!=cgId||DateTimeOffset.TryParse(Text(cg,"last_updated"),out var cgAt)&&(cgAt<DateTimeOffset.UtcNow.AddMinutes(-5)||cgAt>DateTimeOffset.UtcNow.AddMinutes(5))))cg=default;
            if(cg.ValueKind==JsonValueKind.Object){
                var market=Child(cg,"market_data");price=Number(Child(market,"current_price"),"usd")??price;cap=Number(Child(market,"market_cap"),"usd")??cap;fdv=Number(Child(market,"fully_diluted_valuation"),"usd")??fdv;volume=Number(Child(market,"total_volume"),"usd")??volume;
                if(description=="")description=Text(Child(cg,"description"),"en",6000);
                var urls=Child(cg,"links");if(!links.Any(l=>l.Label=="Website"))AddLink("Website",FirstLink(Child(urls,"homepage")));if(!links.Any(l=>l.Label=="Explorer"))AddLink("Explorer",FirstLink(Child(urls,"blockchain_site")));var handle=Text(urls,"twitter_screen_name");if(!links.Any(l=>l.Label=="Twitter")&&Regex.IsMatch(handle,"^[a-zA-Z0-9_]{1,15}$"))AddLink("Twitter","https://x.com/"+handle);
                var platforms=Child(cg,"platforms");if(platforms.ValueKind==JsonValueKind.Object)foreach(var platform in platforms.EnumerateObject()){if(platform.Value.ValueKind==JsonValueKind.String&&platform.Value.GetString() is {Length:>0} address)AddNetwork(Chain(platform.Name),platform.Name,address);}
            }
            var explorer=item.Network switch{"eth"=>"https://etherscan.io/token/","base"=>"https://basescan.org/token/","bsc"=>"https://bscscan.com/token/","arbitrum"=>"https://arbiscan.io/token/","polygon_pos"=>"https://polygonscan.com/token/","solana"=>"https://solscan.io/token/",_=>""};if(explorer!=""&&item.Address!=""&&!links.Any(l=>l.Label=="Explorer"))AddLink("Explorer",explorer+Uri.EscapeDataString(item.Address));
            var statistics=await statisticsTask;if(statistics is not null){price=statistics.PriceUsd??price;cap=statistics.MarketCapUsd??cap;fdv=statistics.FullyDilutedValuationUsd??fdv;volume=statistics.Volume24hUsd??volume;notes.AddRange(statistics.Notes);}
            var history=await historyTask;
            if(history is not null){points.AddRange(history.Prices);chartSource=history.ChartSource;notes.AddRange(history.Notes);}
            if(cgId!=""&&SafeId(cgId)) {
                try{var stats=await CoinJson($"{cgRoot}/coins/{Uri.EscapeDataString(cgId)}/ohlc?vs_currency=usd&days=365",3600,metadataToken);var candles=Rows(stats).Where(r=>r.ValueKind==JsonValueKind.Array&&r.GetArrayLength()>=5).ToArray();if(candles.Length>0&&candles.Min(r=>r[0].GetInt64())<=DateTimeOffset.UtcNow.AddDays(-360).ToUnixTimeMilliseconds()&&candles.Max(r=>r[0].GetInt64())>=DateTimeOffset.UtcNow.AddDays(-2).ToUnixTimeMilliseconds()){high52=candles.Max(r=>r[2].GetDecimal());low52=candles.Min(r=>r[3].GetDecimal());if(low52<0||high52<low52){high52=null;low52=null;}else notes.Add("52-week high/low uses CoinGecko's full-year aggregated OHLC candles.");}}
                catch(Exception)when(!token.IsCancellationRequested){}
            }
            if(points.Count<2)notes.Add("Not enough published price history to draw this range.");
            if(high52 is null)notes.Add("52-week high/low is unavailable: the current provider plan did not return verified full-year OHLC coverage.");
            notes.Add("Networks are published deployments, not a guarantee of current trading liquidity. External links are provider-supplied.");
            var ordered=points.DistinctBy(p=>p.At).OrderBy(p=>p.At).ToArray();if(ordered.Length>1500){var full=ordered;ordered=Enumerable.Range(0,1500).Select(i=>full[(int)((long)i*(full.Length-1)/1499)]).ToArray();}
            var result=new CoinDetail(item,range,price,cap,fdv,volume,high52,low52,ordered,networks.DistinctBy(n=>(n.Id,n.Address)).ToArray(),links.DistinctBy(l=>l.Label).ToArray(),description,chartSource,notes.ToArray(),DateTimeOffset.UtcNow);
            cache.Set(cacheKey,result,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(30),Size=1});return result;
        } finally{gate.Release();}
    }
}
