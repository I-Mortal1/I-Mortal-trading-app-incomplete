using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Caching.Memory;

public sealed record ListingQuote(string Key,string Status,decimal? PriceUsd,string Source,DateTimeOffset? ObservedAt,string Message);
public sealed partial class MarketFeed
{
    static bool FreshPrice(decimal? value,DateTimeOffset? at)=>value is >0&&at>=DateTimeOffset.UtcNow.AddSeconds(-90)&&at<=DateTimeOffset.UtcNow.AddSeconds(5);
    static string AssetAddress(string value)=>value.StartsWith("0x")?value.ToLowerInvariant():value;
    public async Task<ListingQuote[]> ListingPrices(string[] keys,CancellationToken token)
    {
        if(keys.Length is <1 or >50||keys.Any(k=>k is null||!Regex.IsMatch(k,"^[a-f0-9]{64}$")))throw new ArgumentException("Request 1–50 registered listing keys.");
        var items=keys.Distinct().Select(k=>(Key:k,Token:logoRegistry.TryGetValue("detail:"+k,out MarketToken? t)?t:null)).ToArray();
        var results=new System.Collections.Concurrent.ConcurrentDictionary<string,ListingQuote>();
        foreach(var item in items){
            if(item.Token is null){results[item.Key]=new(item.Key,"unknown",null,"",null,"Listing expired; refresh search.");continue;}
            if(cache.TryGetValue("listing-quote:"+item.Key,out ListingQuote? saved)&&saved is not null&&(saved.Status!="live"||FreshPrice(saved.PriceUsd,saved.ObservedAt)))results[item.Key]=saved;
        }
        var pending=items.Where(i=>i.Token is not null&&!results.ContainsKey(i.Key)).ToArray();
        void Save(string key,decimal? value,string source,DateTimeOffset? observed,bool available){
            if((value is not >0||observed is null)&&!(results.TryGetValue(key,out var priorQuote)&&priorQuote.Status=="stale")&&logoRegistry.TryGetValue("detail:"+key,out MarketToken? existing)&&existing is not null&&FreshPrice(existing.PriceUsd,existing.ObservedAt)){value=existing.PriceUsd;observed=existing.ObservedAt;source=existing.Source;}
            var status=FreshPrice(value,observed)?"live":value is >0?"stale":available?"unquoted":"unavailable";
            if(status!="live"&&results.TryGetValue(key,out var previous)&&previous.Status=="stale")return;
            var message=status switch{"live"=>"Latest provider quote", "stale"=>"Provider quote is stale", "unquoted"=>"Provider has no tracked price for this listing",_=>"Price provider unavailable; retrying automatically"};
            var quote=new ListingQuote(key,status,status=="live"?value:null,source,observed,message);results[key]=quote;
            cache.Set("listing-quote:"+key,quote,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=TimeSpan.FromSeconds(status=="live"?20:5),Size=1});
            if(status=="live"&&logoRegistry.TryGetValue("detail:"+key,out MarketToken? item)&&item is not null)
                logoRegistry.Set("detail:"+key,item with{PriceUsd=value,ObservedAt=observed!.Value},new MemoryCacheEntryOptions{SlidingExpiration=TimeSpan.FromHours(24),Size=1});
        }
        async Task Cmc(){
            var group=pending.Where(i=>i.Token!.Source=="coinmarketcap").ToArray();if(group.Length==0)return;
            var slugs=group.Select(i=>new Uri(i.Token!.Url).Segments.Last().Trim('/')).Where(s=>Regex.IsMatch(s,"^[a-z0-9-]+$")).Distinct().Order().ToArray();
            try {
                var root=await CoinJson("https://pro-api.coinmarketcap.com/public-api/v3/cryptocurrency/quotes/latest?slug="+Uri.EscapeDataString(string.Join(',',slugs))+"&convert=USD",20,token);
                var data=Child(root,"data");if(data.ValueKind is not (JsonValueKind.Array or JsonValueKind.Object))throw new InvalidDataException();
                var rows=data.ValueKind==JsonValueKind.Array?Rows(data).ToArray():data.EnumerateObject().Select(p=>p.Value).ToArray();
                foreach(var row in rows.Where(r=>group.Any(i=>new Uri(i.Token!.Url).Segments.Last().Trim('/')==Text(r,"slug")&&(i.Token.CoinMarketCapId is null||i.Token.CoinMarketCapId==CmcId(r)))))RememberCmcQuote(row);
                foreach(var item in group){
                    var slug=new Uri(item.Token!.Url).Segments.Last().Trim('/');var row=rows.FirstOrDefault(r=>Text(r,"slug")==slug&&(item.Token.CoinMarketCapId is null||CmcId(r)==item.Token.CoinMarketCapId));
                    var quotes=Child(row,"quote");var quote=quotes.ValueKind==JsonValueKind.Array?Rows(quotes).FirstOrDefault(r=>Text(r,"symbol")=="USD"):Child(quotes,"USD");
                    DateTimeOffset? observed=DateTimeOffset.TryParse(Text(quote,"last_updated"),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var at)?at:null;
                    Save(item.Key,Number(quote,"price"),"coinmarketcap",observed,true);
                }
            }catch(Exception)when(!token.IsCancellationRequested){foreach(var item in group)Save(item.Key,null,"coinmarketcap",null,false);}
        }
        async Task Kraken(){
            var group=pending.Where(i=>i.Token!.Source=="kraken").ToArray();if(group.Length==0)return;
            try {
                var pairs=await CoinJson("https://api.kraken.com/0/public/AssetPairs",3600,token);
                var ticks=await CoinJson("https://api.kraken.com/0/public/Ticker",20,token);
                if(Rows(Child(pairs,"error")).Any()||Rows(Child(ticks,"error")).Any())throw new InvalidDataException();
                var catalog=Child(pairs,"result");var quotes=Child(ticks,"result");if(catalog.ValueKind!=JsonValueKind.Object||quotes.ValueKind!=JsonValueKind.Object)throw new InvalidDataException();
                decimal? Last(string key){var row=Rows(Child(Child(quotes,key),"c")).FirstOrDefault();return row.ValueKind==JsonValueKind.String&&decimal.TryParse(row.GetString(),NumberStyles.Float,CultureInfo.InvariantCulture,out var price)&&price>0?price:null;}
                var rates=new Dictionary<string,decimal>{{"USD",1m}};
                foreach(var pair in catalog.EnumerateObject()){var name=Text(pair.Value,"wsname").Split('/');if(name.Length==2&&name[1]=="USD"&&Last(pair.Name) is decimal value)rates[name[0]]=value;}
                foreach(var item in group){
                    decimal? value=item.Token!.Symbol=="USD"?1m:null;
                    foreach(var pair in catalog.EnumerateObject()){
                        var name=Text(pair.Value,"wsname").Split('/');if(name.Length!=2||name[0]!=item.Token!.Symbol||!rates.TryGetValue(name[1],out var rate))continue;
                        if(Last(pair.Name) is decimal last){value=last*rate;if(name[1]=="USD")break;}
                    }
                    Save(item.Key,value,"kraken",DateTimeOffset.UtcNow,true);
                }
            }catch(Exception)when(!token.IsCancellationRequested){foreach(var item in group)Save(item.Key,null,"kraken",null,false);}
        }
        async Task Exchange(string source){
            var group=pending.Where(i=>i.Token!.Source==source).ToArray();if(group.Length==0)return;
            try {var rows=await ExchangeListings(source,token);foreach(var item in group){var row=rows.FirstOrDefault(r=>r.Symbol==item.Token!.Symbol&&r.Url==item.Token.Url);Save(item.Key,row?.PriceUsd,source,row?.ObservedAt,true);}}
            catch(Exception)when(!token.IsCancellationRequested){foreach(var item in group)Save(item.Key,null,source,null,false);}
        }
        using var concurrency=new SemaphoreSlim(3);
        async Task Contracts(IGrouping<string,(string Key,MarketToken? Token)> group){
            await concurrency.WaitAsync(token);
            try {
                var entries=group.ToArray();var remaining=entries;
                try {
                    var rootUrl=geckoProKey is null?"https://api.geckoterminal.com/api/v2/":"https://pro-api.coingecko.com/api/v3/onchain/";
                    var root=await CoinJson(rootUrl+"networks/"+Uri.EscapeDataString(group.Key)+"/tokens/multi/"+Uri.EscapeDataString(string.Join(',',entries.Select(i=>i.Token!.Address).Distinct())),20,token);
                    if(Child(root,"data").ValueKind!=JsonValueKind.Array)throw new InvalidDataException();
                    var data=Rows(Child(root,"data")).Where(r=>Text(r,"id").StartsWith(group.Key+"_",StringComparison.Ordinal)).Select(r=>Child(r,"attributes")).ToArray();
                    foreach(var item in entries){var row=data.FirstOrDefault(r=>AssetAddress(Text(r,"address"))==AssetAddress(item.Token!.Address));if(Number(row,"price_usd") is >0)Save(item.Key,Number(row,"price_usd"),"geckoterminal",DateTimeOffset.UtcNow,true);}
                    remaining=entries.Where(i=>!results.TryGetValue(i.Key,out var quote)||quote.Status!="live").ToArray();
                }catch(Exception)when(!token.IsCancellationRequested){}
                if(remaining.Length==0)return;
                var chain=group.Key switch{"eth"=>"ethereum","polygon_pos"=>"polygon","avax"=>"avalanche",_=>group.Key};
                try {
                    var root=await CoinJson("https://api.dexscreener.com/tokens/v1/"+Uri.EscapeDataString(chain)+"/"+Uri.EscapeDataString(string.Join(',',remaining.Select(i=>i.Token!.Address).Distinct())),20,token);
                    if(root.ValueKind!=JsonValueKind.Array)throw new InvalidDataException();
                    foreach(var item in remaining){
                        var pair=Rows(root).Where(r=>Text(r,"chainId")==chain&&AssetAddress(Text(Child(r,"baseToken"),"address"))==AssetAddress(item.Token!.Address)&&Number(r,"priceUsd") is >0&&Number(Child(r,"liquidity"),"usd") is >0).OrderByDescending(r=>Number(Child(r,"liquidity"),"usd")).FirstOrDefault();
                        Save(item.Key,Number(pair,"priceUsd"),"dexscreener",DateTimeOffset.UtcNow,true);
                    }
                }catch(Exception)when(!token.IsCancellationRequested){foreach(var item in remaining)Save(item.Key,null,"geckoterminal",null,false);}
            }finally{concurrency.Release();}
        }
        var contractGroups=pending.Where(i=>i.Token!.Source is not ("coinmarketcap" or "kraken" or "coinbase" or "binance")&&SafeId(i.Token.Network)&&i.Token.Network!="unknown"&&SafeId(i.Token.Address)).GroupBy(i=>i.Token!.Network);
        await Task.WhenAll(new[]{Cmc(),Kraken(),Exchange("coinbase"),Exchange("binance")}.Concat(contractGroups.SelectMany(g=>g.Chunk(30).Select(chunk=>Contracts(chunk.GroupBy(i=>i.Token!.Network).Single())))));
        var unresolved=pending.Where(i=>i.Token!.Source=="coinmarketcap"&&results.TryGetValue(i.Key,out var quote)&&quote.Status!="live"&&SafeId(i.Token.Network)&&i.Token.Network!="unknown"&&SafeId(i.Token.Address));
        await Task.WhenAll(unresolved.GroupBy(i=>i.Token!.Network).SelectMany(g=>g.Chunk(30).Select(chunk=>Contracts(chunk.GroupBy(i=>i.Token!.Network).Single()))));
        return items.Select(i=>results.TryGetValue(i.Key,out var quote)?quote:new ListingQuote(i.Key,"unquoted",null,i.Token?.Source??"",null,"No exact market identity available")).ToArray();
    }
    public async Task<MarketPrice?> RegisteredPrice(string key,CancellationToken token)
    {
        if(!HasCoin(key)||!logoRegistry.TryGetValue("detail:"+key,out MarketToken? item)||item is null)return null;
        if(cache.TryGetValue("listing-quote:"+key,out ListingQuote? saved)&&saved is not null&&saved.Status=="live"&&FreshPrice(saved.PriceUsd,saved.ObservedAt))return new(item.Network,item.Address,item.Symbol,saved.PriceUsd!.Value,saved.Source,saved.ObservedAt!.Value);
        if(saved?.Status!="stale"&&FreshPrice(item.PriceUsd,item.ObservedAt))return new(item.Network,item.Address,item.Symbol,item.PriceUsd!.Value,item.Source,item.ObservedAt);
        if(item.Address!=""&&item.Network!="unknown"){
            var direct=await Price(item.Network,item.Address,item.Symbol,token);
            return direct is null?null:direct with{Address=item.Address};
        }
        var quote=(await ListingPrices([key],token))[0];
        return quote.Status!="live"?null:new(item.Network,item.Address,item.Symbol,quote.PriceUsd!.Value,quote.Source,quote.ObservedAt!.Value);
    }
}
