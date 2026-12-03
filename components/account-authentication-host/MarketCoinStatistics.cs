using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;

public sealed record CoinStatistics(MarketToken Token,decimal? PriceUsd,decimal? MarketCapUsd,decimal? FullyDilutedValuationUsd,decimal? Volume24hUsd,string Source,DateTimeOffset ObservedAt,string[] Notes);
public sealed partial class MarketFeed
{
    void RememberCmcQuote(JsonElement row){
        if(CmcId(row) is not long id)return;
        var quote=Child(row,"quote");var usd=quote.ValueKind==JsonValueKind.Array?Rows(quote).FirstOrDefault(q=>Text(q,"symbol")=="USD"):Child(quote,"USD");
        if(usd.ValueKind!=JsonValueKind.Object)return;
        var url=$"https://pro-api.coinmarketcap.com/public-api/v3/cryptocurrency/quotes/latest?id={id}&convert=USD";
        cache.Set("coin-json:"+url,JsonSerializer.SerializeToElement(new{data=new[]{row}}),new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(30),Size=1});
    }
    readonly SemaphoreSlim[] statisticsLocks=Enumerable.Range(0,64).Select(_=>new SemaphoreSlim(1)).ToArray();
    static long? NativeCmcId(MarketToken item)=>item.CoinMarketCapId??(item.Address==""&&item.Source is "coinbase" or "binance" or "kraken"?item.Symbol switch{"BTC" or "XBT"=>1L,"ETH"=>1027,"SOL"=>5426,"BNB"=>1839,"LTC"=>2,"DOGE" or "XDG"=>74,"XRP"=>52,"ADA"=>2010,"DOT"=>6636,"XLM"=>512,_=>(long?)null}:null);
    static string NativeGeckoId(long? id)=>id switch{1=>"bitcoin",1027=>"ethereum",5426=>"solana",1839=>"binancecoin",2=>"litecoin",74=>"dogecoin",52=>"ripple",2010=>"cardano",6636=>"polkadot",512=>"stellar",_=>""};
    static string GeckoId(MarketToken item)=>item.ProjectId?.StartsWith("coingecko:",StringComparison.Ordinal)==true?item.ProjectId[10..]:NativeGeckoId(NativeCmcId(item));
    static string NativeNetwork(long? id)=>id switch{1=>"bitcoin",1027=>"eth",5426=>"solana",1839=>"bsc",2=>"litecoin",74=>"dogecoin",52=>"xrp",2010=>"cardano",6636=>"polkadot",512=>"stellar",_=>""};
    public async Task<CoinStatistics?> Statistics(string key,CancellationToken token){
        if(!HasCoin(key)||!logoRegistry.TryGetValue("detail:"+key,out MarketToken? item)||item is null)return null;
        var cacheKey="coin-statistics:"+key;if(cache.TryGetValue(cacheKey,out CoinStatistics? saved))return saved;
        var gate=statisticsLocks[Convert.ToByte(key[..2],16)%statisticsLocks.Length];await gate.WaitAsync(token);
        try{
            if(cache.TryGetValue(cacheKey,out saved))return saved;
            using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);budget.CancelAfter(TimeSpan.FromSeconds(5));
            var notes=new List<string>();var id=NativeCmcId(item);var cgId=GeckoId(item);decimal? price=null,cap=null,fdv=null,volume=null;var source="";var observed=DateTimeOffset.UtcNow;
            if(id is null&&item.Address!=""&&logoRegistry.TryGetValue("cmc-contract:"+ContractKey(item.Network,item.Address),out long mapped))id=mapped;
            if(id is >0){
                try{
                    using var requestBudget=CancellationTokenSource.CreateLinkedTokenSource(budget.Token);requestBudget.CancelAfter(TimeSpan.FromSeconds(2));
                    var root=await CoinJson($"https://pro-api.coinmarketcap.com/public-api/v3/cryptocurrency/quotes/latest?id={id}&convert=USD",30,requestBudget.Token);
                    var data=Child(root,"data");var row=data.ValueKind==JsonValueKind.Array?Rows(data).FirstOrDefault(r=>CmcId(r)==id):Child(data,id.Value.ToString(CultureInfo.InvariantCulture));
                    if(CmcId(row)!=id)throw new InvalidDataException("Statistics identity mismatch.");
                    var quote=Child(row,"quote");var usd=quote.ValueKind==JsonValueKind.Array?Rows(quote).FirstOrDefault(q=>Text(q,"symbol")=="USD"):Child(quote,"USD");
                    if(DateTimeOffset.TryParse(Text(usd,"last_updated"),out var at)){if(at<DateTimeOffset.UtcNow.AddMinutes(-5)||at>DateTimeOffset.UtcNow.AddMinutes(5))throw new InvalidDataException("Stale statistics.");observed=at;}
                    else notes.Add("Provider did not publish a quote timestamp; figures are a retrieved snapshot.");
                    price=Number(usd,"price");cap=Number(usd,"market_cap");fdv=Number(usd,"fully_diluted_market_cap");volume=Number(usd,"volume_24h");source="CoinMarketCap";
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("CoinMarketCap statistics unavailable; checking verified fallback identity.");}
            }
            if((price is null||cap is null||fdv is null||volume is null)&&SafeId(cgId)){
                try{
                    var root=geckoProKey is null?"https://api.coingecko.com/api/v3":"https://pro-api.coingecko.com/api/v3";
                    var row=await CoinJson($"{root}/coins/{cgId}?localization=false&tickers=false&community_data=false&developer_data=false",60,budget.Token);
                    if(Text(row,"id")!=cgId)throw new InvalidDataException("Statistics identity mismatch.");
                    if(DateTimeOffset.TryParse(Text(row,"last_updated"),out var at)){if(at<DateTimeOffset.UtcNow.AddMinutes(-5)||at>DateTimeOffset.UtcNow.AddMinutes(5))throw new InvalidDataException("Stale statistics.");if(source=="")observed=at;}
                    else notes.Add("CoinGecko did not publish a quote timestamp; figures are a retrieved snapshot.");
                    var market=Child(row,"market_data");price??=Number(Child(market,"current_price"),"usd");cap??=Number(Child(market,"market_cap"),"usd");fdv??=Number(Child(market,"fully_diluted_valuation"),"usd");volume??=Number(Child(market,"total_volume"),"usd");source=source==""?"CoinGecko":source+" / CoinGecko";
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("Verified aggregate statistics unavailable.");}
            }
            if((price is null||cap is null||fdv is null||volume is null)&&item.Address!=""&&item.Network!="unknown"){
                try{
                    var root=await CoinJson($"https://api.geckoterminal.com/api/v2/networks/{Uri.EscapeDataString(item.Network)}/tokens/{Uri.EscapeDataString(item.Address)}?include=top_pools",30,budget.Token);var data=Child(root,"data");var row=Child(data,"attributes");
                    if(Text(data,"id")!=item.Network+"_"+item.Address||!string.Equals(Text(row,"address"),item.Address,ContractComparison(item.Address)))throw new InvalidDataException("Statistics contract mismatch.");
                    price??=Number(row,"price_usd");cap??=Number(row,"market_cap_usd");fdv??=Number(row,"fdv_usd");volume??=Number(Child(row,"volume_usd"),"h24");source=source==""?"GeckoTerminal":source+" / GeckoTerminal";
                }catch(Exception)when(!token.IsCancellationRequested){notes.Add("Exact-contract market statistics unavailable.");}
            }
            decimal? Valid(decimal? n)=>n is >=0?n:null;
            var result=new CoinStatistics(item,price is >0?price:null,Valid(cap),Valid(fdv),Valid(volume),source,observed,notes.ToArray());
            cache.Set(cacheKey,result,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(price is >0?30:5),Size=1});return result;
        }finally{gate.Release();}
    }
}
