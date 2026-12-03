using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Caching.Memory;

public sealed partial class MarketFeed
{
    sealed record SearchCoin(long Id,string Name,string Symbol,string Slug,string Network,string Address,string Text,int? Rank,bool? Active);
    sealed record SearchCatalog(SearchCoin[] Coins,bool Complete,DateTimeOffset ExpiresAt);
    readonly object searchIndexGate=new();
    volatile SearchCatalog? searchCatalog;
    Task<SearchCatalog>? searchIndexTask;
    static string SearchText(string value)=>Regex.Replace(Regex.Replace(value.ToLowerInvariant(),@"(.)\1+","$1"),@"[^\p{L}\p{N}]","");
    readonly object geckoDirectoryGate=new();
    Task<JsonElement[]>? geckoDirectoryTask;
    JsonElement[] geckoDirectory=[];
    DateTimeOffset geckoDirectoryExpires;
    Task<JsonElement[]> GeckoDirectory(){
        lock(geckoDirectoryGate){
            if(geckoDirectoryExpires>DateTimeOffset.UtcNow)return Task.FromResult(geckoDirectory);
            if(geckoDirectoryTask is {IsCompleted:false})return geckoDirectoryTask;
            return geckoDirectoryTask=LoadGeckoDirectory();
        }
    }
    async Task<JsonElement[]> LoadGeckoDirectory(){
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try{
            var root=geckoProKey is null?"https://api.coingecko.com/api/v3":"https://pro-api.coingecko.com/api/v3";
            using var doc=await Json(root+"/coins/list?include_platform=true",budget.Token,16_000_000);
            if(doc.RootElement.ValueKind!=JsonValueKind.Array)throw new InvalidDataException();
            geckoDirectory=Rows(doc.RootElement).Select(r=>r.Clone()).ToArray();geckoDirectoryExpires=DateTimeOffset.UtcNow.AddHours(1);
        }catch(Exception){geckoDirectoryExpires=DateTimeOffset.UtcNow.AddSeconds(30);}
        return geckoDirectory;
    }
    async Task<MarketToken[]> GeckoCatalogSearch(string network,string query,int page,bool contract,CancellationToken token){
        var rows=await GeckoDirectory().WaitAsync(token);var needle=SearchText(query);var result=new List<MarketToken>();if(!contract&&needle.Length==0)return [];
        foreach(var row in rows){
            var id=Text(row,"id");if(!SafeId(id)||PumpMetadata(row))continue;
            var name=Text(row,"name");var symbol=Text(row,"symbol",30);
            if(!contract&&!new[]{name,symbol,id}.Any(value=>SearchText(value).Contains(needle,StringComparison.Ordinal)))continue;
            var platforms=Child(row,"platforms");if(platforms.ValueKind!=JsonValueKind.Object)continue;
            foreach(var platform in platforms.EnumerateObject()){
                var chain=Chain(platform.Name);if(chain=="unknown"||!SafeId(chain)||network!="all"&&network!=chain||platform.Value.ValueKind!=JsonValueKind.String)continue;
                var address=platform.Value.GetString()??"";if(address==""||address.Length>160||!Regex.IsMatch(address,@"^[a-zA-Z0-9_:\-]+$"))continue;
                if(contract&&!string.Equals(query,address,ContractComparison(query)))continue;
                result.Add(new("geckoterminal",chain,name,symbol.ToUpperInvariant(),address,null,null,null,$"https://www.geckoterminal.com/{chain}/tokens/{address}",null,DateTimeOffset.UtcNow,ContractStatus:"confirmed",ContractSource:"coingecko",ProjectId:"coingecko:"+id));
            }
        }
        return result.Where(t=>!Excluded(t)).OrderByDescending(t=>SearchText(t.Name)==needle||SearchText(t.Symbol)==needle).ThenBy(t=>t.Name).Skip((page-1)*100).Take(101).Select(WithLogo).ToArray();
    }
    public void WarmSearchIndex(){_ = SearchIndex();_ = GeckoDirectory();}
    Task<SearchCatalog> SearchIndex(){
        lock(searchIndexGate){
            if(searchCatalog is { } saved&&saved.ExpiresAt>DateTimeOffset.UtcNow)return Task.FromResult(saved);
            if(searchIndexTask is {IsCompleted:false})return searchCatalog?.Coins.Length>0?Task.FromResult(searchCatalog):searchIndexTask;
            searchIndexTask=BuildSearchIndex();return searchCatalog?.Coins.Length>0?Task.FromResult(searchCatalog):searchIndexTask;
        }
    }
    async Task<SearchCatalog> BuildSearchIndex(){
        using var budget=new CancellationTokenSource(TimeSpan.FromSeconds(30));var coins=new List<SearchCoin>();var complete=false;
        try{
            // One shared refresh, not one paginated scan for every keystroke.
            for(var page=0;page<40;page++){
                using var doc=await Json($"https://pro-api.coinmarketcap.com/public-api/v1/cryptocurrency/map?listing_status=active,inactive,untracked&start={page*5000+1}&limit=5000&sort=id",budget.Token,16_000_000);
                if((Number(Child(doc.RootElement,"status"),"error_code")??0)!=0||Child(doc.RootElement,"data").ValueKind!=JsonValueKind.Array)throw new InvalidDataException();
                var rows=Rows(Child(doc.RootElement,"data")).ToArray();
                foreach(var row in rows){
                    if(PumpMetadata(row)||CmcId(row) is not long id)continue;
                    var slug=Text(row,"slug");if(!SafeId(slug))continue;var platform=Child(row,"platform");var symbol=Text(row,"symbol",30);var name=Text(row,"name");
                    var network=Chain(Text(platform,"slug"));if(network=="")network=id switch{1=>"bitcoin",1027=>"eth",5426=>"solana",1839=>"bsc",_=>"unknown"};
                    coins.Add(new(id,name,symbol,slug,network,Text(platform,"token_address"),SearchText(name)+"|"+SearchText(symbol)+"|"+SearchText(slug),CmcRank(row),CmcActive(row)));
                }
                // Publish each verified page immediately. Browsing must not wait
                // for the entire (up to 200k-entry) directory to finish downloading.
                var published=coins.Concat(searchCatalog?.Coins??[]).DistinctBy(c=>c.Id).ToArray();
                searchCatalog=new SearchCatalog(published,false,DateTimeOffset.UtcNow);
                if(rows.Length<5000){complete=true;break;}
            }
        }catch(Exception){/* Publish a bounded partial directory and retry later. */}
        var result=new SearchCatalog(coins.Concat(searchCatalog?.Coins??[]).DistinctBy(c=>c.Id).ToArray(),complete,DateTimeOffset.UtcNow.AddSeconds(complete?900:60));
        searchCatalog=result;return result;
    }
    async Task<MarketToken[]> FastSearchPreview(string network,string query,CancellationToken token){
        using var previewBudget=CancellationTokenSource.CreateLinkedTokenSource(token);previewBudget.CancelAfter(TimeSpan.FromSeconds(2));
        async Task<JsonElement[]> Get(string url){
            try{var root=await CoinJson(url,300,previewBudget.Token);var data=Child(root,"data");return data.ValueKind==JsonValueKind.Array?Rows(data).ToArray():data.ValueKind==JsonValueKind.Object?data.EnumerateObject().Select(p=>p.Value).ToArray():[];}
            catch(Exception)when(!token.IsCancellationRequested){return [];}
        }
        var previewSlug=Regex.Replace(query.ToLowerInvariant(),"[^a-z0-9]+","-").Trim('-');
        var symbols=Regex.IsMatch(query,"^[a-zA-Z0-9._-]{1,30}$")?Get("https://pro-api.coinmarketcap.com/public-api/v1/cryptocurrency/map?symbol="+Uri.EscapeDataString(query.ToUpperInvariant())):Task.FromResult(Array.Empty<JsonElement>());
        var responses=await Task.WhenAll(Get("https://pro-api.coinmarketcap.com/public-api/v2/cryptocurrency/info?slug="+Uri.EscapeDataString(previewSlug)),symbols);
        var rows=responses.SelectMany(r=>r).Where(r=>SearchText(Text(r,"name"))==SearchText(query)||Text(r,"symbol").Equals(query,StringComparison.OrdinalIgnoreCase)).DistinctBy(CmcId).OrderByDescending(r=>CmcActive(r)==false?0:CmcActive(r)==true?2:1).ThenByDescending(r=>SearchText(Text(r,"name"))==SearchText(query)).ThenBy(r=>CmcRank(r)??int.MaxValue);
        var tokens=new List<MarketToken>();foreach(var row in rows.Take(100)){
            if(PumpMetadata(row)||CmcId(row) is not long id)continue;var slug=Text(row,"slug");if(!SafeId(slug))continue;
            var platform=Child(row,"platform");var chain=Chain(Text(platform,"slug"));if(chain=="")chain=id switch{1=>"bitcoin",1027=>"eth",5426=>"solana",1839=>"bsc",_=>"unknown"};
            if(network!="all"&&chain!=network)continue;var address=Text(platform,"token_address");
            tokens.Add(WithLogo(new("coinmarketcap",chain,Text(row,"name"),Text(row,"symbol",30),address,null,null,null,"https://coinmarketcap.com/currencies/"+slug+"/",Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{id}.png"),DateTimeOffset.UtcNow,ContractStatus:address==""?"unavailable":"source-reported",ContractSource:address==""?null:"coinmarketcap",CoinMarketCapId:id,MarketRank:CmcRank(row),ActiveMarket:CmcActive(row))));
        }
        return tokens.Where(t=>!Excluded(t)).ToArray();
    }
    // Network browsing pages the shared identity catalogs, not the global top-100
    // quote feed. Metadata and prices deliberately have independent lifecycles.
    public async Task<MarketSnapshot> NetworkCatalog(string network,int page,CancellationToken token) {
        if(!SafeId(network)||network=="all"||page is <1 or >10000)throw new ArgumentException("Invalid network catalog page.");
        var primary=SearchIndex();var secondary=GeckoDirectory();
        var warm=Task.WhenAll((Task)primary,secondary);
        await Task.WhenAny(warm,Task.Delay(500,token));token.ThrowIfCancellationRequested();
        var cmc=primary.IsCompletedSuccessfully?primary.Result:searchCatalog;
        var gecko=secondary.IsCompletedSuccessfully?secondary.Result:geckoDirectory;
        var now=DateTimeOffset.UtcNow;
        var key=$"network-catalog:{network}:{cmc?.Coins.Length??0}:{gecko.Length}";
        if(!cache.TryGetValue(key,out MarketToken[]? catalog)) {
            var rows=new List<MarketToken>();
            if(cmc is not null)foreach(var c in cmc.Coins.Where(c=>c.Network==network).OrderBy(c=>c.Active==false?1:0).ThenBy(c=>c.Rank??int.MaxValue).ThenBy(c=>c.Id))
                rows.Add(new("coinmarketcap",c.Network,c.Name,c.Symbol,c.Address,null,null,null,"https://coinmarketcap.com/currencies/"+c.Slug+"/",Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{c.Id}.png"),now,ContractStatus:c.Address==""?"unavailable":"source-reported",ContractSource:c.Address==""?null:"coinmarketcap",CoinMarketCapId:c.Id,MarketRank:c.Rank,ActiveMarket:c.Active));
            var deployments=new Dictionary<string,List<MarketToken>>(StringComparer.Ordinal);
            foreach(var row in gecko) {
                var id=Text(row,"id");if(!SafeId(id)||PumpMetadata(row))continue;
                var platforms=Child(row,"platforms");if(platforms.ValueKind!=JsonValueKind.Object)continue;
                foreach(var platform in platforms.EnumerateObject()) {
                    if(Chain(platform.Name)!=network||platform.Value.ValueKind!=JsonValueKind.String)continue;
                    var address=platform.Value.GetString()??"";if(!Regex.IsMatch(address,@"^[a-zA-Z0-9_:\-]{1,160}$"))continue;
                    var item=new MarketToken("geckoterminal",network,Text(row,"name"),Text(row,"symbol",30).ToUpperInvariant(),address,null,null,null,$"https://www.geckoterminal.com/{network}/tokens/{address}",null,now,ContractStatus:"confirmed",ContractSource:"coingecko",ProjectId:"coingecko:"+id);
                    var contract=ContractKey(network,address);if(!deployments.TryGetValue(contract,out var matches))deployments[contract]=matches=[];
                    matches.Add(item);
                }
            }
            var seen=new HashSet<string>();
            for(var i=0;i<rows.Count;i++)if(rows[i].Address!="") {
                var contract=ContractKey(network,rows[i].Address);seen.Add(contract);
                if(deployments.TryGetValue(contract,out var matches)&&matches.Select(t=>t.ProjectId).Distinct().Count()==1)
                    rows[i]=rows[i] with{ProjectId=matches[0].ProjectId,ContractStatus="confirmed",ContractSource="coingecko"};
            }
            rows.AddRange(deployments.Where(p=>!seen.Contains(p.Key)&&p.Value.Select(t=>t.ProjectId).Distinct().Count()==1).Select(p=>p.Value[0]).OrderBy(t=>t.Name));
            catalog=rows.Where(t=>!Excluded(t)).ToArray();
            // Do not pin a partial cold-start view while the shared directories warm.
            if(primary.IsCompletedSuccessfully&&secondary.IsCompletedSuccessfully&&cmc is {Coins.Length:>0})
                cache.Set(key,catalog,new MemoryCacheEntryOptions{AbsoluteExpirationRelativeToNow=gecko.Length>0&&cmc.Complete?TimeSpan.FromMinutes(2):TimeSpan.FromSeconds(10),Size=1});
        }
        var ready=primary.IsCompletedSuccessfully&&secondary.IsCompletedSuccessfully;
        var slice=catalog!.Skip((page-1)*100).Take(101).ToArray();var more=slice.Length>100;
        var status=new MarketSourceStatus("coinmarketcap",ready?"available":"loading",slice.Take(100).Count(),more||!ready,
            "Cached CoinMarketCap primary deployments and CoinGecko chain contracts. Prices load independently; provider catalog coverage may be incomplete."+(gecko.Length==0?" CoinGecko directory is temporarily unavailable.":"")+(cmc is {Complete:false}?" CoinMarketCap directory is partial and refreshing.":""),more?page+1:!ready?page:null);
        return new(slice.Take(100).Select(WithLogo).ToArray(),[status],now,page,network);
    }
    async Task<MarketToken[]> SearchDeployments(SearchCoin[] candidates,string network,CancellationToken token) {
        if(candidates.Length==0)return [];
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);budget.CancelAfter(TimeSpan.FromSeconds(2));
        try {
            var ids=candidates.Take(10).ToDictionary(c=>c.Id);
            var root=await CoinJson("https://pro-api.coinmarketcap.com/public-api/v2/cryptocurrency/info?id="+string.Join(",",ids.Keys),900,budget.Token);
            var data=Child(root,"data");if(data.ValueKind!=JsonValueKind.Object)return [];
            var result=new List<MarketToken>();
            foreach(var entry in data.EnumerateObject()) {
                var row=entry.Value;if(CmcId(row) is not long id||!ids.TryGetValue(id,out var coin)||PumpMetadata(row))continue;
                var deployments=Rows(Child(row,"contract_address")).Select(c=>(Network:Chain(Text(Child(Child(c,"platform"),"coin"),"slug")),Address:Text(c,"contract_address"))).ToList();
                var platform=Child(row,"platform");deployments.Add((Chain(Text(platform,"slug")),Text(platform,"token_address")));
                foreach(var deployment in deployments.Distinct()) {
                    if(deployment.Network!=network||!Regex.IsMatch(deployment.Address,@"^[a-zA-Z0-9_:\-]{1,160}$"))continue;
                    result.Add(new("coinmarketcap",network,coin.Name,coin.Symbol,deployment.Address,null,null,null,"https://coinmarketcap.com/currencies/"+coin.Slug+"/",Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{id}.png"),DateTimeOffset.UtcNow,ContractStatus:"source-reported",ContractSource:"coinmarketcap",CoinMarketCapId:id,MarketRank:coin.Rank,ActiveMarket:coin.Active));
                }
            }
            return result.Where(t=>!Excluded(t)).ToArray();
        }catch(Exception)when(!token.IsCancellationRequested){return [];}
    }
    public async Task<MarketSnapshot> QuickSearch(string network,string query,int page,CancellationToken token){
        query=query.Trim().TrimStart('$').Trim();
        if(!SafeId(network)||query.Length is <1 or >160||page is <1 or >10000)throw new ArgumentException("Invalid token search.");
        var now=DateTimeOffset.UtcNow;var result=new List<MarketToken>();bool more=false;string coverage;
        var contract=Regex.IsMatch(query,@"^(0x[0-9a-fA-F]{2,128}(?:::[a-zA-Z0-9_]+){0,2}|[1-9A-HJ-NP-Za-km-z]{32,64}|(?:EQ|UQ|kQ|0Q)[a-zA-Z0-9_-]{46}|-?[0-9]:[a-fA-F0-9]{64})$");
        var secondary=GeckoCatalogSearch(network,query,page,contract,token);
        if(contract){
            // Exact cached primary deployment matches avoid a provider request entirely.
            if(searchCatalog is {} known)foreach(var c in known.Coins.Where(c=>(network=="all"||network==c.Network)&&string.Equals(query,c.Address,ContractComparison(query))))
                result.Add(new("coinmarketcap",c.Network,c.Name,c.Symbol,c.Address,null,null,null,"https://coinmarketcap.com/currencies/"+c.Slug+"/",Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{c.Id}.png"),now,ContractStatus:"source-reported",ContractSource:"coinmarketcap",CoinMarketCapId:c.Id,MarketRank:c.Rank,ActiveMarket:c.Active));
            // Secondary deployments still resolve directly by exact metadata, never by ticker.
            try{if(result.Count==0){using var directBudget=CancellationTokenSource.CreateLinkedTokenSource(token);directBudget.CancelAfter(TimeSpan.FromSeconds(2));var root=await CoinJson("https://pro-api.coinmarketcap.com/public-api/v2/cryptocurrency/info?address="+Uri.EscapeDataString(query),900,directBudget.Token);var data=Child(root,"data");
            if(data.ValueKind==JsonValueKind.Object)foreach(var entry in data.EnumerateObject()){
                var row=entry.Value;var slug=Text(row,"slug");if(!SafeId(slug)||CmcId(row) is not long id||PumpMetadata(row))continue;
                var deployments=Rows(Child(row,"contract_address")).Select(c=>(Network:Chain(Text(Child(Child(c,"platform"),"coin"),"slug")),Address:Text(c,"contract_address"))).ToList();
                var platform=Child(row,"platform");deployments.Add((Chain(Text(platform,"slug")),Text(platform,"token_address")));
                foreach(var deployment in deployments.Distinct()){
                    var match=string.Equals(query,deployment.Address,ContractComparison(query));
                    if(!match||!SafeId(deployment.Network)||deployment.Network=="unknown"||network!="all"&&network!=deployment.Network)continue;
                    result.Add(new("coinmarketcap",deployment.Network,Text(row,"name"),Text(row,"symbol",30),deployment.Address,null,null,null,"https://coinmarketcap.com/currencies/"+slug+"/",Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{id}.png"),now,ContractStatus:"source-reported",ContractSource:"coinmarketcap",CoinMarketCapId:id,MarketRank:CmcRank(row),ActiveMarket:CmcActive(row)));
                }
            }
            }}catch(Exception)when(!token.IsCancellationRequested){}
            coverage="Exact contract and network matched against the CoinMarketCap catalog.";
        }else{
            var directoryTask=SearchIndex();
            if(!directoryTask.IsCompleted&&searchCatalog is null&&Regex.IsMatch(query,"^[a-zA-Z0-9 ._'-]{2,80}$")){
                var preview=await FastSearchPreview(network,query,token);
                result.AddRange(preview);
            }
            // Typing must not wait for every CMC directory page on a cold start.
            await Task.WhenAny(directoryTask,Task.Delay(TimeSpan.FromSeconds(2),token));token.ThrowIfCancellationRequested();
            var directory=directoryTask.IsCompletedSuccessfully?await directoryTask:searchCatalog??new SearchCatalog([],false,now);var needle=SearchText(query);
            var matches=directory.Coins.Where(c=>(network=="all"||network==c.Network)&&needle.Length>0&&c.Text.Contains(needle,StringComparison.Ordinal))
                .OrderByDescending(c=>c.Active==false?0:c.Active==true?2:1).ThenByDescending(c=>SearchText(c.Name)==needle).ThenBy(c=>c.Rank??int.MaxValue).ThenByDescending(c=>c.Symbol.Equals(query,StringComparison.OrdinalIgnoreCase)).ThenBy(c=>c.Id).Skip((page-1)*100).Take(101).ToArray();
            if(network!="all"&&matches.Length==0&&page==1) {
                // A primary-network map is not the full deployment list. Resolve
                // known catalog IDs on the selected chain before returning empty.
                var otherChains=directory.Coins.Where(c=>needle.Length>0&&c.Text.Contains(needle,StringComparison.Ordinal))
                    .OrderByDescending(c=>SearchText(c.Symbol)==needle||SearchText(c.Name)==needle).ThenBy(c=>c.Rank??int.MaxValue).Take(10).ToArray();
                result.AddRange(await SearchDeployments(otherChains,network,token));
                if(result.Count==0&&otherChains.Length==0&&query.Length>=3)result.AddRange(await FastSearchPreview(network,query,token));
            }
            more=matches.Length>100;
            foreach(var c in matches.Take(100))result.Add(new("coinmarketcap",c.Network,c.Name,c.Symbol,c.Address,null,null,null,"https://coinmarketcap.com/currencies/"+c.Slug+"/",Icon($"https://s2.coinmarketcap.com/static/img/coins/64x64/{c.Id}.png"),now,ContractStatus:c.Address==""?"unavailable":"source-reported",ContractSource:c.Address==""?null:"coinmarketcap",CoinMarketCapId:c.Id,MarketRank:c.Rank,ActiveMarket:c.Active));
            coverage=directory.Complete?"Search across the cached CoinMarketCap directory. Prices refresh independently.":"Provider returned a partial catalog; additional entries may require a retry.";
        }
        var cmcCount=result.Count;
        // An absent CMC entry must not hide a contract-backed project in the other catalog.
        MarketToken[] gecko;
        try{gecko=await secondary.WaitAsync(TimeSpan.FromMilliseconds(500),token);}
        catch(TimeoutException){gecko=[];}
        var verifiedProjects=gecko.GroupBy(t=>ContractKey(t.Network,t.Address)).Where(g=>g.Select(t=>t.ProjectId).Distinct().Count()==1).ToDictionary(g=>g.Key,g=>g.First());
        for(var i=0;i<result.Count;i++)if(result[i].Address!=""&&verifiedProjects.TryGetValue(ContractKey(result[i].Network,result[i].Address),out var matched))
            result[i]=result[i] with {ProjectId=matched.ProjectId,ContractStatus="confirmed",ContractSource="coingecko"};
        var identities=result.Where(t=>t.Address!="").Select(t=>ContractKey(t.Network,t.Address)).ToHashSet();
        result.AddRange(gecko.Take(100).Where(t=>!identities.Contains(ContractKey(t.Network,t.Address))));
        var hasMore=more||gecko.Length>100;
        var sources=new[]{new MarketSourceStatus("coinmarketcap","available",cmcCount,hasMore,coverage,hasMore?page+1:null),new MarketSourceStatus("geckoterminal",geckoDirectory.Length>0?"available":"unavailable",Math.Min(100,gecko.Length),false,"CoinGecko catalog identity and exact chain contracts. Live prices load independently.")};
        return new(result.Where(t=>!Excluded(t)).DistinctBy(t=>(t.Source,t.Network,t.Address,t.Url)).Select(WithLogo).ToArray(),sources,now,page,network);
    }
}
