using System.Net.Http.Json;
using System.Numerics;
using System.Text.Json;
using System.Text.RegularExpressions;
namespace IMortal.AccountAuthentication;

// Indicative prices only: no calldata, permit payload, approval or signing API.
public sealed record UniswapQuoteRequest(int ChainId,string TokenIn,string TokenOut,string Amount,string Swapper,int SlippageBps);
public sealed record UniswapQuoteResult(int ChainId,string TokenIn,string TokenOut,string AmountIn,string AmountOut,string QuoteId,string Routing,string? SwapGasFeeBaseUnits,string? PermitGasFeeBaseUnits,bool IndicativeOnly=true,bool ExecutionAuthorized=false);
public sealed class UniswapQuoteService(HttpClient client,string? apiKey)
{
    // Mirrors active documented router versions only. ZKsync is intentionally
    // absent because its only listed version (2.0) passed the provider's
    // 2026-10-21 support sunset and no replacement is documented yet.
    private static readonly IReadOnlyDictionary<int,string> RouterVersions=new Dictionary<int,string>
    {
        [1]="2.1.2",[10]="2.1.2",[56]="2.1.2",[130]="2.1.2",[137]="2.1.2",
        [143]="2.1.2",[196]="2.1.2",[480]="2.1.2",[1868]="2.1.2",
        [4217]="2.1.2",[4326]="2.1.2",[4663]="2.1.2",[5042]="2.1.2",[8453]="2.1.2",
        [42161]="2.1.2",[42220]="2.1.2",[43114]="2.1.2",[57073]="2.1.2",
        [59144]="2.1.2",[99901]="2.1.2",[7777777]="2.1.2"
    };
    private static readonly HashSet<string> Routings=["CLASSIC","DUTCH_V2","DUTCH_V3","PRIORITY","WRAP","UNWRAP","BRIDGE"];
    private readonly SemaphoreSlim gate=new(1,1);
    private long nextRequest;
    private static bool CredentialEcho(string text,string key)
    {
        var bytes=System.Text.Encoding.ASCII.GetBytes(key);
        var b64=Convert.ToBase64String(bytes);var hex=Convert.ToHexString(bytes);
        return new[]{key,b64,b64.TrimEnd('=').Replace('+','-').Replace('/','_'),hex,hex.ToLowerInvariant()}.Any(value=>text.Contains(value,StringComparison.Ordinal));
    }
    private static bool Address(string? value)=>value is not null&&Regex.IsMatch(value,@"\A0x[0-9a-fA-F]{40}\z");
    private static bool Amount(string? value)=>value is not null&&Regex.IsMatch(value,@"\A[1-9][0-9]{0,77}\z")&&BigInteger.Parse(value)<(BigInteger.One<<256);
    private static bool MatchesChain(JsonElement record,int expected,params string[] fields)
    {
        foreach(var field in fields)
        {
            var seen=false;
            foreach(var property in record.EnumerateObject())
            {
                if(!property.NameEquals(field))continue;
                if(seen||property.Value.ValueKind!=JsonValueKind.Number||
                    !property.Value.TryGetInt32(out var actual)||actual!=expected)return false;
                seen=true;
            }
        }
        return true;
    }
    public async Task<UniswapQuoteResult> Quote(UniswapQuoteRequest request,CancellationToken ct)
    {
        if(request is null||!RouterVersions.ContainsKey(request.ChainId)||!Address(request.TokenIn)||!Address(request.TokenOut)||!Address(request.Swapper)||string.Equals(request.TokenIn,request.TokenOut,StringComparison.OrdinalIgnoreCase)||!Amount(request.Amount)||request.SlippageBps is <1 or >100)throw new ArgumentException("UNISWAP_INTENT_REJECTED");
        if(string.IsNullOrWhiteSpace(apiKey)||apiKey.Length>4096||apiKey.Any(c=>c<33||c>126))throw new InvalidOperationException("UNISWAP_CONFIGURATION_REQUIRED");
        if(!await gate.WaitAsync(0,ct))throw new InvalidOperationException("UNISWAP_RATE_LIMITED");
        if(Environment.TickCount64<nextRequest){gate.Release();throw new InvalidOperationException("UNISWAP_RATE_LIMITED");}
        try
        {
            nextRequest=Environment.TickCount64+250;
            using var message=new HttpRequestMessage(HttpMethod.Post,"https://trade-api.gateway.uniswap.org/v1/quote");
            message.Headers.Add("x-api-key",apiKey);message.Headers.Accept.ParseAdd("application/json");
            message.Headers.Add("x-universal-router-version",RouterVersions[request.ChainId]);
            // Leave protocols unset so the provider can select its best currently
            // supported route. A V3-only filter silently rejects valid V2/V4 and
            // UniswapX routes and is not a safety control.
            message.Content=JsonContent.Create(new{type="EXACT_INPUT",tokenInChainId=request.ChainId,tokenOutChainId=request.ChainId,tokenIn=request.TokenIn,tokenOut=request.TokenOut,amount=request.Amount,swapper=request.Swapper,slippageTolerance=request.SlippageBps/100m});
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);deadline.CancelAfter(TimeSpan.FromSeconds(15));
            using var response=await client.SendAsync(message,HttpCompletionOption.ResponseHeadersRead,deadline.Token);
            if(!response.IsSuccessStatusCode)throw new InvalidOperationException("UNISWAP_QUOTE_UNAVAILABLE");
            await using var stream=await response.Content.ReadAsStreamAsync(deadline.Token);
            using var bytes=new MemoryStream();var buffer=new byte[8192];int read;
            while((read=await stream.ReadAsync(buffer,deadline.Token))>0){if(bytes.Length+read>1_000_000)throw new InvalidOperationException("UNISWAP_QUOTE_REJECTED");bytes.Write(buffer,0,read);}
            using var json=JsonDocument.Parse(bytes.ToArray());var root=json.RootElement;var quote=root.GetProperty("quote");
            var input=quote.GetProperty("input");var output=quote.GetProperty("output");var id=quote.GetProperty("quoteId").GetString();var amountOut=output.GetProperty("amount").GetString();
            if(!MatchesChain(root,request.ChainId,"chainId","tokenInChainId","tokenOutChainId")||
                !MatchesChain(quote,request.ChainId,"chainId","tokenInChainId","tokenOutChainId")||
                !MatchesChain(input,request.ChainId,"chainId")||!MatchesChain(output,request.ChainId,"chainId"))
                throw new InvalidOperationException("UNISWAP_QUOTE_REJECTED");
            var routing=root.GetProperty("routing").GetString();
            if(routing is null||!Routings.Contains(routing)||!string.Equals(input.GetProperty("token").GetString(),request.TokenIn,StringComparison.OrdinalIgnoreCase)||input.GetProperty("amount").GetString()!=request.Amount||!string.Equals(output.GetProperty("token").GetString(),request.TokenOut,StringComparison.OrdinalIgnoreCase)||!Amount(amountOut)||id is null||!Regex.IsMatch(id,@"\A[a-zA-Z0-9_-]{1,128}\z"))throw new InvalidOperationException("UNISWAP_QUOTE_REJECTED");
            var swapGas=Fee(root,"swapGasFee");var permitGas=Fee(root,"permitGasFee");
            var result=new UniswapQuoteResult(request.ChainId,request.TokenIn,request.TokenOut,request.Amount,amountOut!,id,routing,swapGas,permitGas);
            if(CredentialEcho(JsonSerializer.Serialize(result),apiKey))throw new InvalidOperationException("UNISWAP_QUOTE_REJECTED");
            return result;
        }
        catch(OperationCanceledException) when(ct.IsCancellationRequested){throw new OperationCanceledException(ct);}
        catch{throw new InvalidOperationException("UNISWAP_QUOTE_UNAVAILABLE");}
        finally{gate.Release();}
    }
    private static string? Fee(JsonElement root,string field)
    {
        if(!root.TryGetProperty(field,out var property)||property.ValueKind==JsonValueKind.Null)return null;
        if(property.ValueKind!=JsonValueKind.String)throw new InvalidOperationException("UNISWAP_QUOTE_REJECTED");
        var value=property.GetString();
        if(value is null||!Regex.IsMatch(value,@"\A(?:0|[1-9][0-9]{0,77})\z")||BigInteger.Parse(value)>=(BigInteger.One<<256))
            throw new InvalidOperationException("UNISWAP_QUOTE_REJECTED");
        return value;
    }
}
