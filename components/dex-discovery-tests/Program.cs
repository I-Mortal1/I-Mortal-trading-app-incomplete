using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;

var root = Path.GetFullPath(args[0]);
var catalog = Path.Combine(root,"components/account-authentication-host/wwwroot/exchange-catalog.json");
var settings = new ConfigurationBuilder().AddInMemoryCollection().Build();
var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true };
var snapshotWeb = Path.Combine(root,"components/account-authentication-host/wwwroot");
void WriteSnapshot(List<(string ExchangeId,string Network,string? Cursor,DexDiscoveryPage Result)> rows)
{
    var web=snapshotWeb;var directory=Path.Combine(web,"dex-market-pages");Directory.CreateDirectory(directory);
    var index=new List<object>();
    foreach(var row in rows){var name=Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(row.ExchangeId+"\n"+row.Network+"\n"+row.Cursor)))+".json";File.WriteAllText(Path.Combine(directory,name),JsonSerializer.Serialize(row.Result,options));index.Add(new {exchangeId=row.ExchangeId,network=row.Network,cursor=row.Cursor,path="/dex-market-pages/"+name});}
    File.WriteAllText(Path.Combine(web,"dex-market-snapshots.json"),JsonSerializer.Serialize(new {generatedAt=DateTimeOffset.UtcNow,pages=index},options));
}
if (args.Contains("--capture-public"))
{
    // Explicit fresh output keeps public observations separate from source and
    // historical evidence. A bounded capture never claims an entire universe.
    string CaptureArg(string name) { var i=Array.IndexOf(args,name);return i>=0&&i+1<args.Length?args[i+1]:throw new ArgumentException("Capture option required: "+name); }
    snapshotWeb=Path.GetFullPath(CaptureArg("--snapshot-output"));
    if(Directory.Exists(snapshotWeb)||File.Exists(snapshotWeb))throw new ArgumentException("Fresh snapshot output required");
    if(!int.TryParse(CaptureArg("--max-pages"),out var maxPages)||maxPages<1||maxPages>100)throw new ArgumentException("Page budget must be 1..100");
    var onlyRaydium=args.Contains("--raydium-only");
    Directory.CreateDirectory(snapshotWeb);
    using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect=false,UseCookies=false }) { Timeout=TimeSpan.FromSeconds(25) };
    client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 IMortal-PublicDexDiscovery/1.0");
    var service = new DexMarketDiscovery(client,settings,catalog);var pages = new List<(string ExchangeId,string Network,string? Cursor,DexDiscoveryPage Result)>();
    foreach(var (venue,network) in new[]{("hyperliquid","Hyperliquid"),("curve","Ethereum"),("raydium","Solana"),("uniswap","Ethereum"),("pancakeswap","BNB Chain"),("aerodrome","Base"),("jupiter","Solana")})
    {
        if(onlyRaydium&&venue!="raydium")continue;
        string? cursor=null;var seen=new HashSet<string>();var identities=new HashSet<string>();var count=0;var pageCount=0;
        do {
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(150));
            var page=await service.Search(venue,network,cursor,null,deadline.Token);
            pageCount++;
            if(page.Items.Length>0&&page.Items.All(p=>identities.Contains(p.Id)))throw new InvalidDataException("Provider repeated a complete page");
            foreach(var pair in page.Items)identities.Add(pair.Id);
            if(pageCount==maxPages&&page.NextCursor is not null)page=page with {Coverage="preview-partial-page-budget",Message="Read-only bounded multi-page snapshot. More pools remain upstream; this is not the full market universe or execution authorization."};
            pages.Add((venue,network,cursor,page));count+=page.Items.Length;
            cursor=page.NextCursor;
            if(cursor is not null&&!seen.Add(cursor))throw new Exception("Discovery cursor did not advance");
        }while(cursor is not null&&pageCount<maxPages);
        WriteSnapshot(pages);
        Console.WriteLine($"{venue}: {pageCount} pages, {count} metadata instruments, {identities.Count} unique instruments; more upstream: {cursor is not null}; no execution authorization");
    }
    WriteSnapshot(pages);
    return;
}
int checks=0;
void Check(bool condition,string label){if(!condition)throw new Exception(label);checks++;}
HttpResponseMessage Response(object value)=>new(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(value),Encoding.UTF8,"application/json")};
var calls=new List<string>();
var handler=new FakeHandler(async request=>{
    calls.Add(request.RequestUri!.Host);
    var body=request.Content is null?null:JsonNode.Parse(await request.Content.ReadAsStringAsync());
    if(request.RequestUri.Host=="api.hyperliquid.xyz")return body?["type"]?.ToString() switch {
        "spotMeta"=>Response(new { tokens=new[]{new { index=0,name="USDC",tokenId="usdc-id" },new{index=1,name="UBTC",tokenId="ubtc-id"}},universe=new[]{new {name="@107",tokens=new[]{1,0},index=107}} }),
        "perpDexs"=>Response(new object?[]{null,new {name="xyz"}}),
        "meta"=>Response(new {collateralToken=0,universe=new[]{new {name=body["dex"]?.ToString()=="xyz"?"xyz:TSLA":"BTC",isDelisted=false},new{name="DELISTED",isDelisted=true}}}),
        _=>throw new Exception("Unexpected info operation") };
    if(request.RequestUri.Host=="api.curve.finance")return Response(new {success=true,data=new {poolData=new[]{new {address="pool-1",coins=new[]{new {symbol="USD",address="coin-1"},new{symbol="USD",address="coin-2"},new{symbol="DAI",address="coin-3"}}}}}});
    if(request.RequestUri.Host=="api-v3.raydium.io")return Response(new {success=true,data=new {hasNextPage=!request.RequestUri.Query.Contains("page=2"),data=new[]{new {id="ray-pool",mintA=new{symbol="SOL",address="mint-a"},mintB=new{symbol="USDC",address="mint-b"}}}}});
    if(request.RequestUri.Host=="gateway.thegraph.com") {
        if(request.RequestUri.ToString().Contains("data-key")||request.Headers.Authorization?.Parameter!="data-key")throw new Exception("Graph key boundary");
        return Response(new {data=new {pools=new[]{new{id="0x123",token0=new{id="token-a",symbol="ETH"},token1=new{id="token-b",symbol="USDC"}}}}});
    }
    return new(HttpStatusCode.Forbidden);
});
using var http=new HttpClient(handler);var discovery=new DexMarketDiscovery(http,settings,catalog);
foreach(var selection in new[]{("hyperliquid","Base"),("uniswap","Hyperliquid"),("jupiter","Ethereum"),("kraken","Exchange account")}){
    try{await discovery.Search(selection.Item1,selection.Item2,null,null,default);throw new Exception("Scope accepted");}catch(ArgumentException){checks++;}
}
Check(calls.Count==0,"Invalid venue/network caused upstream access");
var hyper=await discovery.Search("hyperliquid","Hyperliquid",null,null,default);
Check(hyper.Items.Length==3&&!hyper.ExecutionAuthorized,"Hyper metadata universe or authorization");
Check(hyper.Items.Single(p=>p.Kind=="spot").Instrument=="@107"&&hyper.Items.Single(p=>p.Kind=="spot").Market=="UBTC/USDC","Spot remapped into another asset");
Check(hyper.Items.Any(p=>p.Instrument.Contains("xyz:TSLA"))&&!hyper.Items.Any(p=>p.Market.Contains("DELISTED")),"Builder perpetuals or delisting");
Check(hyper.Items.Select(p=>p.Id).Distinct().Count()==3,"Instrument IDs collided");
var curve=await discovery.Search("curve","Ethereum",null,null,default);
Check(curve.Items.Length==6&&curve.Items.Select(p=>p.Id).Distinct().Count()==6,"Curve pair identity/direction");
Check(curve.Items.Count(p=>p.Market=="USD/DAI")==2,"Duplicate ticker assets silently merged");
var ray=await discovery.Search("raydium","Solana",null,null,default);
Check(ray.Items.Length==2&&ray.NextCursor is not null,"Raydium pagination missing");
Check((await discovery.Search("raydium","Solana",ray.NextCursor,null,default)).NextCursor is null,"Raydium cursor did not advance");
var before=calls.Count;var uni=await discovery.Search("uniswap","Ethereum",null,null,default);
Check(uni.Items.Length==0&&uni.Coverage=="requires-data-connection"&&calls.Count==before,"Missing index silently supplied sample markets");
var jup=await discovery.Search("jupiter","Solana",null,"SOL/USDC",default);
Check(jup.Items.Length==0&&jup.Coverage=="requires-data-connection","Jupiter tokens represented as executable pairs");
try{await discovery.Search("raydium","Solana","../../file",null,default);throw new Exception("Cursor accepted");}catch(ArgumentException){checks++;}
var graphConfig=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>{{"DexDiscovery:GraphApiKey","data-key"},{"DexDiscovery:Subgraphs:0:ExchangeId","uniswap"},{"DexDiscovery:Subgraphs:0:Network","Ethereum"},{"DexDiscovery:Subgraphs:0:Version","v3"},{"DexDiscovery:Subgraphs:0:Id",new string('a',40)}}).Build();
var graph=await new DexMarketDiscovery(http,graphConfig,catalog).Search("uniswap","Ethereum",null,null,default);
Check(graph.Items.Length==2&&graph.Coverage=="configured-index-coverage","Graph adapter/schema");
Check(!JsonSerializer.Serialize(graph).Contains("data-key"),"Provider key in public response");
using var failedHttp=new HttpClient(new FakeHandler(_=>Task.FromResult(new HttpResponseMessage(HttpStatusCode.Found){Headers={Location=new Uri("https://attacker.invalid/")}})));
var failed=await new DexMarketDiscovery(failedHttp,settings,catalog).Search("raydium","Solana",null,null,default);
Check(failed.Items.Length==0&&failed.Coverage=="unavailable"&&!JsonSerializer.Serialize(failed).Contains("attacker"),"Upstream redirect/error leaked");
var validPool=new {id="synthetic-pool",mintA=new{symbol="A",address="mint-a"},mintB=new{symbol="B",address="mint-b"}};
foreach(var invalid in new object[]{
    new {success=true,data=new{hasNextPage=true,data=System.Array.Empty<object>()}},
    new {success=true,data=new{hasNextPage=false,data=new[]{validPool,validPool}}},
    new {success=true,data=new{hasNextPage=false,data=Enumerable.Range(0,101).Select(n=>new{id="pool-"+n,mintA=validPool.mintA,mintB=validPool.mintB}).ToArray()}},
    new {success=true,data=new{hasNextPage=false,data=new[]{new{id="pool",mintA=validPool.mintA,mintB=validPool.mintA}}}},
    new {success=false,data=new{hasNextPage=false,data=new[]{validPool}}},
    new {success=true,data=new{data=new[]{validPool}}}
}){
    using var malformedHttp=new HttpClient(new FakeHandler(_=>Task.FromResult(Response(invalid))));
    var malformed=await new DexMarketDiscovery(malformedHttp,settings,catalog).Search("raydium","Solana",null,null,default);
    Check(malformed.Items.Length==0&&malformed.NextCursor is null&&malformed.Coverage=="unavailable"&&!malformed.ExecutionAuthorized,"Malformed Raydium page accepted");
}
Console.WriteLine($"Passed {checks} read-only DEX discovery checks; no live transactions.");

sealed class FakeHandler(Func<HttpRequestMessage,Task<HttpResponseMessage>> callback):HttpMessageHandler {
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)=>callback(request);
}
