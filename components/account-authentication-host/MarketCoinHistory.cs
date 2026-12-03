using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;

public sealed record CoinHistory(MarketToken Token,string Range,CoinPoint[] Prices,string ChartSource,string[] Notes,DateTimeOffset ObservedAt,int? RetryAfterSeconds=null);
public sealed partial class MarketFeed
{
    readonly MemoryCache historyCache=new(new MemoryCacheOptions{SizeLimit=256});
    readonly SemaphoreSlim[] historyLocks=Enumerable.Range(0,64).Select(_=>new SemaphoreSlim(1)).ToArray();
    readonly System.Collections.Concurrent.ConcurrentDictionary<string,DateTimeOffset> historyCooldown=new();
    async Task<JsonElement> HistoryJson(string url,CancellationToken token){
        if(cache.TryGetValue("coin-json:"+url,out JsonElement saved))return saved;
        var host=new Uri(url).Host;if(historyCooldown.TryGetValue(host,out var until)&&until>DateTimeOffset.UtcNow)throw new InvalidDataException("History provider is cooling down after a rate limit.");
        try{return await CoinJson(url,30,token);}
        catch(HttpRequestException error)when(error.StatusCode==System.Net.HttpStatusCode.TooManyRequests){historyCooldown[host]=DateTimeOffset.UtcNow.AddMinutes(1);throw;}
    }
    public async Task<CoinHistory?> History(string key,string range,CancellationToken token)
    {
        if(!new[]{"1h","1d","1w","1m","1y","all"}.Contains(range))throw new ArgumentException("Invalid chart range.");
        if(!HasCoin(key)||!logoRegistry.TryGetValue("detail:"+key,out MarketToken? item)||item is null)return null;
        var cacheKey=key+":"+range;if(historyCache.TryGetValue(cacheKey,out CoinHistory? saved))return saved;
        var gate=historyLocks[Convert.ToByte(key[..2],16)%historyLocks.Length];await gate.WaitAsync(token);
        try {
            if(historyCache.TryGetValue(cacheKey,out saved))return saved;
            using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);budget.CancelAfter(TimeSpan.FromSeconds(8));
            var ct=budget.Token;var notes=new List<string>();var points=new List<CoinPoint>();var source="";
            var now=DateTimeOffset.UtcNow;var since=range switch{"1h"=>now.AddHours(-1),"1d"=>now.AddDays(-1),"1w"=>now.AddDays(-7),"1m"=>now.AddDays(-30),"1y"=>now.AddDays(-365),_=>DateTimeOffset.UnixEpoch};
            if(cmcApiKey is not null){
                try {
                    var id=item.CoinMarketCapId;
                    if(id is null&&item.Address==""&&item.Source is "coinbase" or "binance" or "kraken")id=(item.Network,item.Symbol) switch{("eth","ETH")=>1027L,("bitcoin","BTC") or ("unknown","XBT")=>1L,("solana","SOL")=>5426L,_=>(long?)null};
                    if(id is null&&item.Address!=""&&logoRegistry.TryGetValue("cmc-contract:"+ContractKey(item.Network,item.Address),out long contractId))id=contractId;
                    if(id is null&&item.Address!=""&&item.Network!="unknown"){
                        using var lookupBudget=CancellationTokenSource.CreateLinkedTokenSource(ct);lookupBudget.CancelAfter(TimeSpan.FromSeconds(2));
                        var metadata=await CoinJson("https://pro-api.coinmarketcap.com/v2/cryptocurrency/info?address="+Uri.EscapeDataString(item.Address),900,lookupBudget.Token);
                        var data=Child(metadata,"data");
                        if(data.ValueKind==JsonValueKind.Object)foreach(var entry in data.EnumerateObject()){
                            var row=entry.Value;var platform=Child(row,"platform");
                            var deployments=Rows(Child(row,"contract_address")).Select(c=>(Network:Chain(Text(Child(Child(c,"platform"),"coin"),"slug")),Address:Text(c,"contract_address"))).Append((Network:Chain(Text(platform,"slug")),Address:Text(platform,"token_address")));
                            if(CmcId(row) is long found&&deployments.Any(d=>d.Network==item.Network&&string.Equals(d.Address,item.Address,item.Address.StartsWith("0x")?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))){id=found;break;}
                        }
                    }
                    if(id is null&&item.Source=="coinmarketcap"){
                        var slug=new Uri(item.Url).AbsolutePath.Split('/',StringSplitOptions.RemoveEmptyEntries).Last();if(!SafeId(slug))throw new InvalidDataException();
                        var metadata=await CoinJson("https://pro-api.coinmarketcap.com/v2/cryptocurrency/info?slug="+Uri.EscapeDataString(slug),900,ct);
                        var data=Child(metadata,"data");if(data.ValueKind==JsonValueKind.Object)id=data.EnumerateObject().Select(p=>p.Value).Where(p=>Text(p,"slug")==slug).Select(CmcId).FirstOrDefault();
                    }
                    if(id is >0){
                        using var cmcBudget=CancellationTokenSource.CreateLinkedTokenSource(ct);cmcBudget.CancelAfter(TimeSpan.FromSeconds(4));
                        var end=now.ToUnixTimeSeconds()/300*300;
                        var interval=range switch{"1h"=>"5m","1d"=>"15m","1w"=>"1h","1m"=>"4h",_=>"1d"};
                        var count=range switch{"1h"=>13,"1d"=>97,"1w"=>169,"1m"=>181,"1y"=>366,_=>10000};
                        var start=range=="all"?DateTimeOffset.Parse("2010-01-01T00:00:00Z",CultureInfo.InvariantCulture).ToUnixTimeSeconds():since.ToUnixTimeSeconds()/300*300;
                        async Task<JsonElement> Quotes(long from,CancellationToken requestToken,int? limit=null)=>await HistoryJson($"https://pro-api.coinmarketcap.com/v3/cryptocurrency/quotes/historical?id={id.Value.ToString(CultureInfo.InvariantCulture)}&time_start={from}&time_end={end}&interval={interval}&count={limit??count}&convert=USD&aux=price,quote_timestamp&skip_invalid=false",requestToken);
                        JsonElement chart;
                        try{if(range=="all")cmcBudget.CancelAfter(TimeSpan.FromSeconds(2));chart=await Quotes(start,cmcBudget.Token);}
                        catch(HttpRequestException error)when(range=="all"&&error.StatusCode is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.BadRequest){
                            chart=await Quotes(now.AddDays(-365).ToUnixTimeSeconds()/300*300,ct,366);notes.Add("All displays the last 365 days allowed by the current CoinMarketCap endpoint access, not lifetime history.");
                        }
                        catch(OperationCanceledException)when(range=="all"&&!ct.IsCancellationRequested){
                            chart=await Quotes(now.AddDays(-365).ToUnixTimeSeconds()/300*300,ct,366);notes.Add("All displays the last 365 days after the extended-history provider request timed out.");
                        }
                        var coinResult=Child(Child(chart,"data"),id.Value.ToString(CultureInfo.InvariantCulture));
                        if(CmcId(coinResult)!=id)throw new InvalidDataException("CoinMarketCap history ID mismatch.");
                        foreach(var row in Rows(Child(coinResult,"quotes"))){
                            var usd=Child(Child(row,"quote"),"USD");
                            if(Number(usd,"price") is >0 and var value&&DateTimeOffset.TryParse(Text(row,"timestamp"),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var at)&&at>=since&&at<=now.AddMinutes(5))points.Add(new(at.ToUnixTimeMilliseconds(),value));
                        }
                        if(points.Count>=2)source="CoinMarketCap · USD historical quotes";
                        else notes.Add("CoinMarketCap has insufficient published observations for this range.");
                    }
                }catch(HttpRequestException error)when(!token.IsCancellationRequested){notes.Add(error.StatusCode switch{
                    System.Net.HttpStatusCode.Forbidden=>"CoinMarketCap denied historical quotes for the current account or requested range; checking fallback providers.",
                    System.Net.HttpStatusCode.Unauthorized=>"CoinMarketCap historical quotes authentication failed; checking fallback providers.",
                    System.Net.HttpStatusCode.TooManyRequests=>"CoinMarketCap historical quotes rate-limited; checking cached and fallback history.",
                    _=>"CoinMarketCap history request failed; checking fallback providers."});
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("CoinMarketCap history unavailable for this range or account access; checking fallback providers.");}
            }
            string cgId="";
            if(item.Source=="coinmarketcap")cgId=item.Url switch{
                "https://coinmarketcap.com/currencies/ethereum/"=>"ethereum","https://coinmarketcap.com/currencies/bitcoin/"=>"bitcoin",
                "https://coinmarketcap.com/currencies/solana/"=>"solana","https://coinmarketcap.com/currencies/bnb/"=>"binancecoin",
                "https://coinmarketcap.com/currencies/litecoin/"=>"litecoin","https://coinmarketcap.com/currencies/dogecoin/"=>"dogecoin",
                "https://coinmarketcap.com/currencies/xrp/"=>"ripple","https://coinmarketcap.com/currencies/cardano/"=>"cardano",
                "https://coinmarketcap.com/currencies/polkadot-new/"=>"polkadot","https://coinmarketcap.com/currencies/polkadot/"=>"polkadot",
                "https://coinmarketcap.com/currencies/stellar/"=>"stellar",_=>""};
            if(cgId==""&&item.Address==""&&item.Source is "coinbase" or "binance" or "kraken")cgId=(item.Network,item.Symbol) switch{("eth","ETH")=>"ethereum",("bitcoin","BTC") or ("unknown","XBT")=>"bitcoin",("solana","SOL")=>"solana",_=>""};
            if(cgId==""&&item.ProjectId?.StartsWith("coingecko:",StringComparison.Ordinal)==true)cgId=item.ProjectId[10..];
            if(points.Count<2&&cgId!=""&&SafeId(cgId)&&!ct.IsCancellationRequested){
                var root=geckoProKey is null?"https://api.coingecko.com/api/v3":"https://pro-api.coingecko.com/api/v3";
                var days=range switch{"1h" or "1d"=>"1","1w"=>"7","1m"=>"30","1y"=>"365",_=>geckoProKey is null?"365":"max"};
                try {
                    using var aggregateBudget=CancellationTokenSource.CreateLinkedTokenSource(ct);aggregateBudget.CancelAfter(TimeSpan.FromSeconds(2));
                    var chart=await HistoryJson($"{root}/coins/{Uri.EscapeDataString(cgId)}/market_chart?vs_currency=usd&days={days}",aggregateBudget.Token);
                    foreach(var row in Rows(Child(chart,"prices")))if(row.ValueKind==JsonValueKind.Array&&row.GetArrayLength()>=2&&row[0].TryGetInt64(out var at)&&row[1].TryGetDecimal(out var price)&&price>0)points.Add(new(at,price));
                    source="CoinGecko · USD aggregate prices";
                    if(range=="all"&&geckoProKey is null)notes.Add("All displays the last 365 days available on the public provider plan, not lifetime history.");
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("Aggregate history unavailable; checking exact-contract pool history.");}
            }
            var nativePair=cgId switch{"ethereum"=>("ETHUSD","XETHZUSD"),"bitcoin"=>("XBTUSD","XXBTZUSD"),"solana"=>("SOLUSD","SOLUSD"),"litecoin"=>("LTCUSD","XLTCZUSD"),"dogecoin"=>("XDGUSD","XDGUSD"),"ripple"=>("XRPUSD","XXRPZUSD"),"cardano"=>("ADAUSD","ADAUSD"),"polkadot"=>("DOTUSD","DOTUSD"),"stellar"=>("XLMUSD","XXLMZUSD"),_=>("","")};
            if(points.Count<2&&nativePair.Item1!=""&&!ct.IsCancellationRequested){
                try {
                    var interval=range switch{"1h"=>1,"1d"=>5,"1w"=>15,"1m"=>60,"1y"=>1440,_=>10080};
                    var chart=await HistoryJson($"https://api.kraken.com/0/public/OHLC?pair={nativePair.Item1}&interval={interval}&since={since.ToUnixTimeSeconds()}",ct);
                    if(Rows(Child(chart,"error")).Any())throw new InvalidDataException();
                    var closes=new List<CoinPoint>();foreach(var row in Rows(Child(Child(chart,"result"),nativePair.Item2)))if(row.ValueKind==JsonValueKind.Array&&row.GetArrayLength()>=5&&row[0].TryGetInt64(out var at)&&at>=0&&at<=long.MaxValue/1000&&decimal.TryParse(row[4].ValueKind==JsonValueKind.String?row[4].GetString():row[4].GetRawText(),NumberStyles.Float,CultureInfo.InvariantCulture,out var price)&&price>0)closes.Add(new(at*1000,price));
                    if(closes.Count>=2){points=closes;source="Kraken · verified native asset/USD market closes";if(range=="all")notes.Add("All displays up to 720 published weekly Kraken candles, not guaranteed lifetime history.");}
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("Native USD market history unavailable.");}
            }
            if(points.Count<2&&item.Address!=""&&SafeId(item.Network)&&SafeId(item.Address)&&item.Network!="unknown"&&!ct.IsCancellationRequested){
                try {
                    var root=geckoProKey is not null?$"https://pro-api.coingecko.com/api/v3/onchain/networks/{item.Network}":geckoDemoKey is not null?$"https://api.coingecko.com/api/v3/onchain/networks/{item.Network}":$"https://api.geckoterminal.com/api/v2/networks/{item.Network}";
                    var metadata=await HistoryJson($"{root}/tokens/{Uri.EscapeDataString(item.Address)}?include=top_pools",ct);
                    var data=Child(metadata,"data");var address=Text(Child(data,"attributes"),"address");
                    if(!string.Equals(address,item.Address,item.Address.StartsWith("0x")?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal))throw new InvalidDataException("Chart contract mismatch.");
                    var prefix=item.Network+"_";var poolId=Text(Rows(Child(Child(Child(data,"relationships"),"top_pools"),"data")).FirstOrDefault(),"id");
                    if(!poolId.StartsWith(prefix,StringComparison.Ordinal)||!SafeId(poolId[prefix.Length..]))throw new InvalidDataException("No published pool.");
                    var pool=poolId[prefix.Length..];var timeframe=range is "1h" or "1d"?"minute":range is "1w" or "1m"?"hour":"day";
                    var aggregate=range switch{"1d"=>15,"1w"=>4,"1m"=>12,_=>1};var limit=range switch{"1h"=>60,"1d"=>96,"1w"=>42,"1m"=>60,"1y"=>365,_=>1000};
                    var chart=await HistoryJson($"{root}/pools/{pool}/ohlcv/{timeframe}?aggregate={aggregate}&limit={limit}&currency=usd&token={Uri.EscapeDataString(item.Address)}",ct);
                    var poolPoints=new List<CoinPoint>();
                    foreach(var row in Rows(Child(Child(Child(chart,"data"),"attributes"),"ohlcv_list")))if(row.ValueKind==JsonValueKind.Array&&row.GetArrayLength()>=5&&row[0].TryGetInt64(out var at)&&at>=0&&at<=long.MaxValue/1000&&row[4].TryGetDecimal(out var price)&&price>0)poolPoints.Add(new(at*1000,price));
                    if(poolPoints.Count>=2){points=poolPoints;source="GeckoTerminal · exact-contract pool USD closes";}
                    notes.Add("Pool charts show published observations from the selected pool; missing periods and lifetime coverage are not filled or invented.");
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("Exact-contract pool history unavailable.");}
            }
            var ordered=points.Where(p=>p.At>=since.ToUnixTimeMilliseconds()&&p.At<=now.AddMinutes(5).ToUnixTimeMilliseconds()).DistinctBy(p=>p.At).OrderBy(p=>p.At).ToArray();
            if(ordered.Length>1500){var all=ordered;ordered=Enumerable.Range(0,1500).Select(i=>all[(int)((long)i*(all.Length-1)/1499)]).ToArray();}
            var transient=notes.Any(n=>n.Contains("unavailable",StringComparison.OrdinalIgnoreCase)||n.Contains("failed",StringComparison.OrdinalIgnoreCase)||n.Contains("rate-limit",StringComparison.OrdinalIgnoreCase));
            int? retry=ordered.Length<2&&transient?Math.Clamp((int)Math.Ceiling(historyCooldown.Values.Where(t=>t>now).Select(t=>(t-now).TotalSeconds).DefaultIfEmpty(5).Max())+1,6,61):null;
            var observed=now;
            if(ordered.Length<2&&transient&&historyCache.TryGetValue("last-good:"+cacheKey,out CoinHistory? previous)&&previous is not null){
                var retained=previous.Prices.Where(p=>p.At>=since.ToUnixTimeMilliseconds()).ToArray();
                if(retained.Length>=2){ordered=retained;source="Cached "+previous.ChartSource;observed=previous.ObservedAt;notes.Add("Showing cached provider observations from "+observed.ToString("O")+" while live history recovers.");}
            }
            if(ordered.Length<2)notes.Add("Not enough published history to draw this range. No chart values have been invented.");
            var result=new CoinHistory(item,range,ordered,source,notes.ToArray(),observed,retry);
            if(ordered.Length>=2&&!source.StartsWith("Cached ",StringComparison.Ordinal))historyCache.Set("last-good:"+cacheKey,result,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromHours(1),Size=1});
            historyCache.Set(cacheKey,result,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(ordered.Length>=2&&retry is null?300:5),Size=1});return result;
        }finally{gate.Release();}
    }
}
