using IMortal.AccountAuthentication;
using System.Net;
using System.Text.Json;
var input=new UniswapQuoteRequest(8453,"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","0x4200000000000000000000000000000000000006","1000000","0x000000000000000000000000000000000000dEaD",50);
var checks=0;
void Check(bool ok){if(!ok)throw new Exception("Quote assertion failed");checks++;}
HttpClient Client(Func<HttpRequestMessage,Task<HttpResponseMessage>> handler)=>new(new Handler(handler));
var quote=new {routing="CLASSIC",quote=new{quoteId="fixture-1",input=new{token=input.TokenIn,amount=input.Amount},output=new{token=input.TokenOut,amount="12345"}},swapGasFee="42000000000000",permitGasFee="0"};
var service=new UniswapQuoteService(Client(async message=>{Check(message.RequestUri!.AbsoluteUri=="https://trade-api.gateway.uniswap.org/v1/quote");Check(message.Headers.GetValues("x-api-key").Single()=="fixture-only");Check(message.Headers.GetValues("x-universal-router-version").Single()=="2.1.2");var body=JsonDocument.Parse(await message.Content!.ReadAsStringAsync());Check(body.RootElement.GetProperty("tokenInChainId").GetInt32()==8453&&body.RootElement.GetProperty("tokenOutChainId").GetInt32()==8453);Check(!body.RootElement.TryGetProperty("protocols",out _));return new(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(quote))};}),"fixture-only");
var result=await service.Quote(input,default);Check(result.AmountOut=="12345"&&result.Routing=="CLASSIC"&&result.SwapGasFeeWei=="42000000000000"&&result.PermitGasFeeWei=="0"&&result.IndicativeOnly&&!result.ExecutionAuthorized);
try{await service.Quote(input,default);throw new Exception("Rate limit bypass");}catch(InvalidOperationException e) when(e.Message=="UNISWAP_RATE_LIMITED"){checks++;}
foreach(var bad in new[]{input with{Amount="0"},input with{Amount="1e3"},input with{ChainId=999},input with{ChainId=288},input with{TokenOut=input.TokenIn},input with{SlippageBps=101}}){try{await service.Quote(bad,default);throw new Exception("Invalid quote accepted");}catch(ArgumentException){checks++;}}
foreach(var chainId in new[]{1,10,56,130,137,143,196,324,480,1868,4217,4326,4663,5042,8453,42161,42220,43114,57073,59144,99901,7777777})
{
    var expectedVersion=chainId==324?"2.0":"2.1.2";var routed=input with{ChainId=chainId};
    var chainService=new UniswapQuoteService(Client(async message=>{Check(message.Headers.GetValues("x-universal-router-version").Single()==expectedVersion);var body=JsonDocument.Parse(await message.Content!.ReadAsStringAsync());Check(body.RootElement.GetProperty("tokenInChainId").GetInt32()==chainId);return new(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(quote))};}),"fixture-only");
    var chainResult=await chainService.Quote(routed,default);Check(chainResult.ChainId==chainId);
}
foreach(var raw in new[]{"{}",JsonSerializer.Serialize(quote).Replace("CLASSIC","CHAINED"),JsonSerializer.Serialize(quote).Replace("12345","0"),new string('x',1_000_001)}){try{await new UniswapQuoteService(Client(_=>Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(raw)})),"fixture-only").Quote(input,default);throw new Exception("Malformed quote accepted");}catch(Exception e) when(e is InvalidOperationException or KeyNotFoundException or JsonException){checks++;}}
// Credential sentinels are synthetic. Provider diagnostics and echoed keys must not escape.
foreach(var leak in new[]{"diagnostic", "fixture-only", Convert.ToHexString(System.Text.Encoding.ASCII.GetBytes("fixture-only")).ToLowerInvariant(), Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes("fixture-only")).TrimEnd('=').Replace('+','-').Replace('/','_')})
{
    var privateClient=Client(_=>leak=="diagnostic"?throw new HttpRequestException("fixture-only confidential diagnostic"):Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(quote).Replace("fixture-1",leak))}));
    try{await new UniswapQuoteService(privateClient,"fixture-only").Quote(input,default);throw new Exception("Credential echo accepted");}
    catch(InvalidOperationException error){Check(error.Message=="UNISWAP_QUOTE_UNAVAILABLE"&&error.InnerException is null&&!error.ToString().Contains("fixture-only"));}
}
Console.WriteLine($"Passed {checks} synthetic wallet quote checks; no provider requests, signing or funds.");
sealed class Handler(Func<HttpRequestMessage,Task<HttpResponseMessage>> action):HttpMessageHandler{protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)=>action(request);}
