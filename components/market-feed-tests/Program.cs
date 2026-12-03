using System.Net;
using System.Text;
using System.Text.Json;
int checks=0;void Check(bool ok,string message){if(!ok)throw new Exception(message);checks++;}
var handler=new FixtureHandler();using var client=new HttpClient(handler);using var feed=new MarketFeed(client);
var snapshots=await Task.WhenAll(feed.Snapshot(default),feed.Snapshot(default));var snapshot=snapshots[0];
Check(ReferenceEquals(snapshots[0],snapshots[1])&&handler.Requests.Select(u=>u.AbsoluteUri).Distinct().Count()==handler.Requests.Count,"concurrent refresh must coalesce");Check(snapshot.Tokens.Length==4,"all four feeds parsed");Check(snapshot.Sources.Where(s=>s.Source is not ("coinbase" or "binance")).All(s=>s.Status=="available"),"four statuses");
var sharedPage=await feed.Page("all","coinmarketcap",1,default);
var beforeNetworkFilters=handler.Requests.Count;
var networkPages=await Task.WhenAll(feed.Page("eth","coinmarketcap",1,default),feed.Page("base","coinmarketcap",1,default));
Check(handler.Requests.Count==beforeNetworkFilters,"network filters reuse enriched global catalog without new upstream requests");
Check(networkPages.All(p=>p.Tokens.All(t=>t.Network==p.Network)),"shared catalog keeps network isolation");
Check(networkPages.All(p=>p.Sources.All(s=>s.Count==p.Tokens.Count(t=>t.Source==s.Source))),"filtered catalog reports accurate per-network counts");
var cmc=snapshot.Tokens.Single(t=>t.Source=="coinmarketcap");Check(cmc.PriceUsd==123.45m&&cmc.Change24h==2.5m,"CMC v3 quote array");Check(cmc.Network=="eth","CMC chain normalized");Check(cmc.Icon?.StartsWith("/market/icons/")==true,"safe icon proxy");
Check(cmc.ContractStatus=="confirmed"&&cmc.ContractSource=="coingecko","exact chain, address, name and symbol corroborated; EVM case ignored");
Check(cmc.ProjectId=="coingecko:fixture-ether","project identity comes from exact verified deployment, not ticker");
Check(snapshot.Tokens.Single(t=>t.Source=="kraken").Address==""&&snapshot.Tokens.Single(t=>t.Source=="kraken").ContractStatus=="unavailable","no fabricated Kraken contract or symbol match");
Check(feed.PositionToken(cmc.DetailKey!)?.Address==cmc.Address,"position lookup accepts exact corroborated deployment");
Check(feed.PositionToken(new string('0',64)) is null,"unknown key cannot resolve a holdings asset");
var gecko=snapshot.Tokens.Single(t=>t.Source=="geckoterminal");Check(gecko.Symbol=="TOK"&&gecko.Name=="Token","pool base token metadata");Check(gecko.Network=="arbitrum_nova","network underscores preserved");Check(gecko.PriceUsd==0.25m&&gecko.MarketCapUsd is null,"no invented unknown market cap");
Check(gecko.ContractStatus=="source-reported","same address with different asset name must not be confirmed");
Check(feed.PositionToken(gecko.DetailKey!) is null,"source-reported deployment cannot bind a user position");
var bankr=snapshot.Tokens.Single(t=>t.Source=="bankr");Check(bankr.PriceUsd is null,"Bankr launch without price remains unknown");Check(bankr.Icon is not null && !handler.Requests.Any(u=>u.Host=="attacker.invalid"),"unsafe launch artwork uses contract resolver instead");
var networks=await feed.Networks(default);Check(networks.Any(n=>n.Id=="eth"&&n.Icon is not null),"network metadata logo");Check(networks.Any(n=>n.Id=="bitcoin"),"native Bitcoin filter");
Check(await feed.Image("not-an-icon",default) is null,"arbitrary icon key rejected");var image=await feed.Image(cmc.Icon!.Split('/').Last(),default);Check(image?.ContentType=="image/png","safe image type accepted");Check(handler.Requests.All(uri=>uri.Scheme=="https"),"only HTTPS upstreams");
using var badClient=new HttpClient(new FixtureHandler{FailBankr=true});using var partial=new MarketFeed(badClient);var degraded=await partial.Snapshot(default);Check(degraded.Sources.Single(s=>s.Source=="bankr").Status=="unavailable","provider error visible");Check(degraded.Tokens.Length==3,"provider failure preserves other feeds");
Check(snapshot.Tokens.Single(t=>t.Source=="kraken").Network=="unknown","Kraken chains are not guessed");
var scoped=await feed.Page("eth","geckoterminal",2,default);Check(scoped.Tokens.All(t=>t.Network=="eth")&&scoped.Tokens.Length==1,"network query retrieves scoped directory");Check(handler.Requests.Any(u=>u.AbsolutePath.Contains("/networks/eth/pools")&&u.Query.Contains("page=2")),"upstream network pagination used");
var requestCount=handler.Requests.Count;var capped=await feed.Page("eth","geckoterminal",11,default);Check(capped.Sources[0].Status=="limited"&&!capped.Sources[0].HasMore,"public page cap explicit");Check(handler.Requests.Count==requestCount,"no unauthorized page-cap bypass");
var bankrEnd=await feed.Page("all","bankr",2,default);Check(bankrEnd.Sources[0].NextPage is null&&bankrEnd.Tokens.Length==0,"Bankr does not fabricate historical pages");
try{await feed.Page("all","pump",1,default);throw new Exception("Pump source accepted");}catch(ArgumentException){checks++;}
Check(degraded.Sources.Single(s=>s.Source=="bankr").NextPage==1,"failed page is retried without skipping");
using var pagingClient=new HttpClient(new FixtureHandler{PaginateCmc=true});using var paging=new MarketFeed(pagingClient);var first=await paging.Page("base","coinmarketcap",1,default);Check(first.Tokens.Length==0&&first.Sources[0].NextPage==2,"empty filtered page preserves continuation");var second=await paging.Page("base","coinmarketcap",2,default);Check(second.Tokens.Length==1&&second.Tokens[0].Symbol=="LATER","listing beyond first 100 accessible");Check(!second.Sources[0].HasMore,"short last page ends correctly");
try{await feed.Page("../invalid","all",1,default);throw new Exception("accepted invalid network");}catch(ArgumentException){checks++;}
using var largeClient=new HttpClient(new FixtureHandler{LargeKraken=true});using var largeFeed=new MarketFeed(largeClient);Check((await largeFeed.Page("all","kraken",1,default)).Tokens.Length==501,"Kraken catalog has no first-100 truncation");
var proHandler=new FixtureHandler();using var proClient=new HttpClient(proHandler);using var proFeed=new MarketFeed(proClient,"fixture-not-real-key");var proPage=await proFeed.Page("eth","geckoterminal",11,default);Check(proPage.Sources[0].Status=="available","configured provider plan can access deeper pages");Check(proHandler.Requests.All(u=>u.Host=="pro-api.coingecko.com")&&proHandler.SawProHeader,"data key goes only to pinned pro host");
var demoHandler=new FixtureHandler();using var demoClient=new HttpClient(demoHandler);using var demoFeed=new MarketFeed(demoClient,null,null,"fixture-not-real-demo");
await demoFeed.Networks(default);await demoFeed.Snapshot(default);Check(demoHandler.SawDemoHeader,"demo key reaches only the pinned CoinGecko Demo host");
var search=await feed.Search("all","coinmarketcap",1,"$Laptop",default);
Check(search.Tokens.Any(t=>t.Symbol=="LAPTOP"&&t.Url.EndsWith("hunter-biden-s-laptop/")),"cash tag resolves beyond loaded listings");
Check(handler.Requests.Any(u=>u.Query.Contains("symbol=LAPTOP")),"direct upstream symbol lookup");
Check(search.Sources[0].NextPage==2,"exact lookup returns before directory scan");
await feed.Search("all","coinmarketcap",2,"Laptop",default);
Check(handler.Requests.Any(u=>u.Query.Contains("active,inactive,untracked")&&u.Query.Contains("start=1")),"broader directory starts after fast symbol result");
Check(networks.Count(n=>n.Id=="eth")==1 && !networks.Any(n=>n.Id=="unsupported"),"duplicate platform aliases and unsupported platform entries excluded");
var fastHandler=new FixtureHandler();using var fastClient=new HttpClient(fastHandler);using var fastFeed=new MarketFeed(fastClient);
await fastFeed.Search("all","all",1,"$Laptop",default);
Check(fastHandler.Requests.Count==2 && fastHandler.Requests[0].Query.Contains("symbol=LAPTOP"),"exact search adds only the shared contract directory");
await fastFeed.Search("all","all",1,"Laptop",default);
Check(fastHandler.Requests.Count==2,"repeated search uses cached source and contract directory");
var bankrImage=await feed.Image(bankr.Icon!.Split('/').Last(),default);
Check(bankrImage?.ContentType=="image/png","missing artwork resolves by matching contract");
Check(handler.Requests.Any(u=>u.AbsolutePath.EndsWith("/tokens/0x123/info")),"logo resolver uses exact network and contract");
Check(snapshot.Tokens.Single(t=>t.Source=="kraken").Icon is not null,"explicit Kraken XBT identity has Bitcoin artwork");
using var forgedClient=new HttpClient(new FixtureHandler{ForgedRaster=true});using var forgedFeed=new MarketFeed(forgedClient);
var forgedToken=(await forgedFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");
Check(await forgedFeed.Image(forgedToken.Icon!.Split('/').Last(),default) is null,"SVG disguised as image/png rejected");
var wrongHandler=new FixtureHandler{WrongLogoAddress=true};using var wrongClient=new HttpClient(wrongHandler);using var wrongFeed=new MarketFeed(wrongClient);
var wrongToken=(await wrongFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="bankr");var wrongKey=wrongToken.Icon!.Split('/').Last();
Check(await wrongFeed.Image(wrongKey,default) is null,"artwork for another contract rejected");
var beforeRetry=wrongHandler.Requests.Count;await wrongFeed.Image(wrongKey,default);
Check(wrongHandler.Requests.Count==beforeRetry,"missing logo negative cache prevents repeated upstream calls");
var metadataHandler=new FixtureHandler{BankrMetadata=true};using var metadataClient=new HttpClient(metadataHandler);using var metadataFeed=new MarketFeed(metadataClient);
var metadataToken=(await metadataFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="bankr");
Check(await metadataFeed.Image(metadataToken.Icon!.Split('/').Last(),default) is not null,"Bankr IPFS metadata image resolved");
Check(metadataHandler.Requests.Any(u=>u.Host=="ipfs.filebase.io")&&!metadataHandler.Requests.Any(u=>u.Host=="ipfs.io"),"CID preserved through working fixed gateway");
using var filteredClient=new HttpClient(new FixtureHandler{FilterPump=true});using var filteredFeed=new MarketFeed(filteredClient);
var filtered=await filteredFeed.Page("all","coinmarketcap",1,default);
Check(filtered.Tokens.Length==1&&filtered.Tokens[0].Symbol=="OTHER","Pump mints and classified ecosystem tokens excluded across CMC listings");
Check(handler.Requests.All(uri=>uri.Host!="frontend-api-v3.pump.fun"),"removed Pump source is never requested");
using var detailClient=new HttpClient(new FixtureHandler{CoinDetailFixture=true});using var detailFeed=new MarketFeed(detailClient);
var detailToken=(await detailFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");
Check(detailToken.DetailKey is {Length:64},"feed issues registered opaque detail identity");
foreach(var chartRange in new[]{"1h","1d","1w","1m","1y","all"}) {
 var series=await detailFeed.History(detailToken.DetailKey!,chartRange,default);
 Check(series?.Prices.Length==2&&series.Range==chartRange,"independent chart history: "+chartRange);
 Check(series!.Prices.All(p=>p.Price>0)&&series.Prices[0].At<series.Prices[^1].At,"positive chronologically ordered chart observations: "+chartRange);
 if(chartRange=="all")Check(series.Notes.Any(n=>n.Contains("365 days")),"public all-time history limits are disclosed");
}
Check(await detailFeed.History(new string('f',64),"1d",default) is null,"history rejects unregistered coins");
var detail=await detailFeed.Coin(detailToken.DetailKey!,"1d",default);
Check(detail?.Prices.Length==2&&detail.PriceUsd==125m,"coin detail fetches actual provider series and price");
Check(detail?.FullyDilutedValuationUsd==2000m&&detail.Volume24hUsd==300m,"coin stats parsed without synthesis");
var independentStats=await detailFeed.Statistics(detailToken.DetailKey!,default);
Check(independentStats is {PriceUsd:125m,MarketCapUsd:1000m,FullyDilutedValuationUsd:2000m,Volume24hUsd:300m},"independent statistics endpoint supplies complete market figures");
Check(await detailFeed.Statistics(new string('f',64),default) is null,"statistics reject unknown lookup keys");
Check(detail?.High52wUsd==200m&&detail.Low52wUsd==50m,"full year OHLC extremes verified");
Check(detail!.Links.Any(l=>l.Label=="Website")&&detail.Links.All(l=>!l.Url.Contains("127.0.0.1")),"provider links validated");
Check(await detailFeed.Coin(new string('f',64),"1d",default) is null,"unknown token identity does not trigger arbitrary requests");
try{await detailFeed.Coin(detailToken.DetailKey!,"invalid",default);throw new Exception("invalid chart range accepted");}catch(ArgumentException){checks++;}
using var deniedClient=new HttpClient(new FixtureHandler{CoinDetailFixture=true,HistoryDenied=true});using var deniedFeed=new MarketFeed(deniedClient);var deniedToken=(await deniedFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");var deniedDetail=await deniedFeed.Coin(deniedToken.DetailKey!,"all",default);
Check((await deniedFeed.History(deniedToken.DetailKey!,"all",default))!.RetryAfterSeconds is >=6 and <=61,"transient history failure advertises bounded automatic retry");
Check(deniedDetail!.Prices.Length==0&&deniedDetail.PriceUsd==125m&&deniedDetail.Notes.Any(n=>n.Contains("unavailable")),"restricted history stays empty while live stats survive");
var contractSearch=await feed.Search("eth","geckoterminal",1,"0x1111111111111111111111111111111111111111",default);
Check(handler.Requests.Any(u=>u.AbsolutePath.EndsWith("/search/pools")&&u.Query.Contains("query=0x1111111111111111111111111111111111111111")&&u.Query.Contains("network=eth")),"contract search uses scoped upstream search endpoint");
Check(contractSearch.Tokens.Length==1&&contractSearch.Tokens[0].Address=="0x1111111111111111111111111111111111111111","contract search excludes the unrelated pair token");
using(var enrichmentClient=new HttpClient(new FixtureHandler{MissingContracts=true}))using(var enrichmentFeed=new MarketFeed(enrichmentClient)) {
 var enriched=await enrichmentFeed.Page("all","coinmarketcap",1,default);
 Check(enriched.Tokens.Length==2&&enriched.Tokens.Any(t=>t.Network=="eth")&&enriched.Tokens.Any(t=>t.Network=="base"),"missing CMC contracts expanded into network-specific listings");
 Check(enriched.Tokens.All(t=>t.Address!="0xBAD"&&t.ContractStatus=="source-reported"),"unrelated CMC metadata rejected and uncorroborated contracts not confirmed");
}
using(var directoryDeniedClient=new HttpClient(new FixtureHandler{DirectoryDenied=true}))using(var directoryDeniedFeed=new MarketFeed(directoryDeniedClient)) {
 var denied=await directoryDeniedFeed.Page("all","coinmarketcap",1,default);
 Check(denied.Tokens.Length==1&&denied.Tokens[0].ContractStatus=="source-reported","directory outage preserves feed without false confirmation");
}
var priceHandler=new PriceFixture();using var priceClient=new HttpClient(priceHandler);using var priceFeed=new MarketFeed(priceClient);
Check((await priceFeed.Price("eth","","ETH",default))?.PriceUsd==3000m,"native price uses fixed coin ID without listing search");
await priceFeed.Price("eth","","ETH",default);Check(priceHandler.Calls==1,"exact price cache");
Check((await priceFeed.Price("eth","0xabc","TOK",default))?.PriceUsd==2m,"contract price direct lookup");
Check(await priceFeed.Price("base","","ETH",default) is null,"unsupported native network is not substituted");
priceHandler.WrongAddress=true;Check(await priceFeed.Price("eth","0xdef","TOK",default) is null,"direct price rejects other contract");
priceHandler.WrongAddress=false;priceHandler.Stale=true;Check(await priceFeed.Price("bitcoin","","BTC",default) is null,"provider-stale native price rejected");
var fallbackHandler=new PriceFixture{KrakenFallback=true};using var fallbackClient=new HttpClient(fallbackHandler);using var fallbackFeed=new MarketFeed(fallbackClient);
var fallbackResults=await Task.WhenAll(Enumerable.Range(0,5).Select(_=>fallbackFeed.Price("eth","","ETH",default)));
Check(fallbackResults.All(p=>p?.PriceUsd==2999m&&p.Source=="kraken"),"ETH fallback survives primary provider rate limit");
Check(fallbackHandler.Calls==2,"concurrent price requests coalesced across providers");
var listingHandler=new FixtureHandler{ListingQuotes=true};using var listingClient=new HttpClient(listingHandler);using var listingFeed=new MarketFeed(listingClient);var listingTokens=(await listingFeed.Snapshot(default)).Tokens;
var allPrices=await listingFeed.ListingPrices(listingTokens.Select(t=>t.DetailKey!).ToArray(),default);
Check(allPrices.Length==4&&allPrices.All(q=>q.Status=="live"),"every source participates in batch pricing");
Check(allPrices.Single(q=>q.Source=="coinmarketcap").PriceUsd==123m,"CMC exact slug; imitation not selected");
var requestsBeforeCachedStats=listingHandler.Requests.Count;
Check((await listingFeed.Statistics(listingTokens.Single(t=>t.Source=="coinmarketcap").DetailKey!,default)) is {MarketCapUsd:1000m,FullyDilutedValuationUsd:2000m,Volume24hUsd:300m},"batched listing quote primes complete market statistics");
Check(listingHandler.Requests.Count==requestsBeforeCachedStats,"opening a quoted coin does not repeat its market-data request");

Check(allPrices.Single(q=>q.Source=="kraken").PriceUsd==60000m,"Kraken published pair pricing");
Check(allPrices.Single(q=>q.Key==listingTokens.Single(t=>t.Source=="bankr").DetailKey).PriceUsd==2m,"Bankr contract priced on exact network");
Check((await listingFeed.RegisteredPrice(listingTokens.Single(t=>t.Source=="coinmarketcap").DetailKey!,default))?.PriceUsd==123m,"selected listing identity shares price service");
Check((await listingFeed.ListingPrices([new string('f',64)],default))[0].Status=="unknown","unregistered identity cannot invoke upstream");
try{await listingFeed.ListingPrices(Enumerable.Repeat(new string('a',64),51).ToArray(),default);throw new Exception("oversized batch");}catch(ArgumentException){checks++;}
using var staleQuoteClient=new HttpClient(new FixtureHandler{ListingQuotes=true,StaleQuotes=true});using var staleQuoteFeed=new MarketFeed(staleQuoteClient);var staleQuoteToken=(await staleQuoteFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");
Check((await staleQuoteFeed.ListingPrices([staleQuoteToken.DetailKey!],default))[0].Status=="stale","old provider timestamps never labeled live");
using var dexClient=new HttpClient(new FixtureHandler{ListingQuotes=true,DexFallback=true});using var dexFeed=new MarketFeed(dexClient);var dexToken=(await dexFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="bankr");
var dexPrice=(await dexFeed.ListingPrices([dexToken.DetailKey!],default))[0];Check(dexPrice.PriceUsd==5m&&dexPrice.Source=="dexscreener","DEX fallback uses exact chain and contract, choosing highest liquidity matching pool");
var keyedHandler=new FixtureHandler{ListingQuotes=true};using var keyedClient=new HttpClient(keyedHandler);using var keyedFeed=new MarketFeed(keyedClient,null,"fixture-not-real");var keyedToken=(await keyedFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");await keyedFeed.ListingPrices([keyedToken.DetailKey!],default);Check(keyedHandler.SawCmcHeader,"configured CMC key uses keyed API only and never leaks to other hosts");
var usdcAddress="0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
using var usdcClient=new HttpClient(new ContractFallbackFixture());using var usdcFeed=new MarketFeed(usdcClient,null,"fixture-key-not-real");
var usdcPrice=await usdcFeed.Price("eth",usdcAddress,"USDC",default);
Check(usdcPrice is {Source:"coinmarketcap",PriceUsd:0.997m},"USDC exact-contract fallback works when DEX price provider fails; no one-dollar peg substitution");
using var wrongChainClient=new HttpClient(new ContractFallbackFixture{WrongChain=true});using var wrongChainFeed=new MarketFeed(wrongChainClient);Check(await wrongChainFeed.Price("eth",usdcAddress,"USDC",default) is null,"CMC fallback rejects same address on another chain");
using var wrongContractClient=new HttpClient(new ContractFallbackFixture{WrongContract=true});using var wrongContractFeed=new MarketFeed(wrongContractClient);Check(await wrongContractFeed.Price("eth",usdcAddress,"USDC",default) is null,"CMC fallback rejects same-symbol other contract");
using var dexUsdcClient=new HttpClient(new ContractFallbackFixture{DexWorks=true});using var dexUsdcFeed=new MarketFeed(dexUsdcClient);Check((await dexUsdcFeed.Price("eth",usdcAddress,"USDC",default)) is {Source:"dexscreener",PriceUsd:0.996m},"USDC DEX alternative survives both primary provider outages");
var slowUsdcHandler=new ContractFallbackFixture{SlowGecko=true};using var slowUsdcClient=new HttpClient(slowUsdcHandler);using var slowUsdcFeed=new MarketFeed(slowUsdcClient);Check((await slowUsdcFeed.Price("eth",usdcAddress,"USDC",default))?.Source=="coinmarketcap"&&slowUsdcHandler.GeckoCancelled,"slow primary cancelled as soon as valid backup price arrives");
using var poolClient=new HttpClient(new PoolQuoteFixture());using var poolFeed=new MarketFeed(poolClient);Check((await poolFeed.Price("base","0xsifi","SIFI",default)) is {Source:"geckoterminal-pool",PriceUsd:0.0002m},"token-level null price falls back to its exact published pool");
using var wrongPoolClient=new HttpClient(new PoolQuoteFixture{WrongToken=true});using var wrongPoolFeed=new MarketFeed(wrongPoolClient);Check(await wrongPoolFeed.Price("base","0xsifi","SIFI",default) is null,"pool fallback rejects another token despite matching symbol");
using var retainedClient=new HttpClient(new FixtureHandler());using var retainedFeed=new MarketFeed(retainedClient);var retained=(await retainedFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");Check((await retainedFeed.ListingPrices([retained.DetailKey!],default))[0].PriceUsd==retained.PriceUsd,"fresh search quote retained when aggregate lookup omits price");
using var exchangeClient=new HttpClient(new ExchangeFixture());using var exchangeFeed=new MarketFeed(exchangeClient);
var coinbaseRows=await exchangeFeed.Page("all","coinbase",1,default);Check(coinbaseRows.Tokens.Length==1&&coinbaseRows.Tokens[0].PriceUsd==2000m,"Coinbase active products with live USD reference rate");
var binanceRows=await exchangeFeed.Page("all","binance",1,default);Check(binanceRows.Tokens.Length==1&&binanceRows.Tokens[0].PriceUsd==1001m,"Binance last price converted using actual quote-currency USD rate, not assumed dollar peg");
Check((await exchangeFeed.Page("all","binance",2,default)).Tokens.Length==0,"exchange catalog has no fabricated pagination");
Check((await exchangeFeed.ListingPrices([coinbaseRows.Tokens[0].DetailKey!,binanceRows.Tokens[0].DetailKey!],default)).All(q=>q.Status=="live"),"both new sources participate in shared quote refresh");
using var offlineClient=new HttpClient(new OfflineNetworkFixture());using var offlineFeed=new MarketFeed(offlineClient);
var offlineNetworks=await offlineFeed.Networks(default);
Check(offlineNetworks.Any(n=>n.Id=="base")&&offlineNetworks.Any(n=>n.Id=="eth")&&offlineNetworks.Any(n=>n.Id=="solana"),"directory outage retains known network carousel filters");
Check(offlineNetworks.Select(n=>n.Id).Distinct().Count()==offlineNetworks.Length,"fallback networks remain unique");
Check(offlineNetworks.Length>=225&&offlineNetworks.All(n=>n.Icon is not null),"complete verified network directory and artwork survive provider outage");
foreach(var network in offlineNetworks)Check(await offlineFeed.Image(network.Icon!.Split('/').Last(),default) is not null,"bundled verified network artwork: "+network.Id);
foreach(var id in new[]{"eth","solana","base","arbitrum","optimism","polygon_pos","avax","bitcoin"}){
 var localNetwork=offlineNetworks.Single(n=>n.Id==id);Check(localNetwork.Icon is not null&&await offlineFeed.Image(localNetwork.Icon.Split('/').Last(),default) is not null,"bundled network logo works during provider outage: "+id);
}

var cmcHistoryHandler=new FixtureHandler{CmcHistory=true};using var cmcHistoryClient=new HttpClient(cmcHistoryHandler);using var cmcHistoryFeed=new MarketFeed(cmcHistoryClient,null,"fixture-history-key");
var cmcHistoryToken=(await cmcHistoryFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");
Check(cmcHistoryToken.CoinMarketCapId==1027,"catalog retains exact CMC numeric identity for charts");
var beforeHistory=cmcHistoryHandler.Requests.Count;
foreach(var r in new[]{"1h","1d","1w","1m","1y","all"}){
 var history=await cmcHistoryFeed.History(cmcHistoryToken.DetailKey!,r,default);
 Check(history!.Prices.Length==2&&history.ChartSource.StartsWith("CoinMarketCap"),"CMC primary chart range: "+r);
 Check(history.Prices[0].Price==10m&&history.Prices[1].Price==20m,"CMC history is filtered, deduplicated and sorted: "+r);
}
Check(cmcHistoryHandler.Requests.Skip(beforeHistory).All(u=>u.Host=="pro-api.coinmarketcap.com"&&u.AbsolutePath.EndsWith("/quotes/historical")&&u.Query.Contains("id=1027")&&!u.Query.Contains("symbol=")),"CMC history uses saved ID without metadata or unrelated providers");
var nativeHistoryToken=(await cmcHistoryFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="kraken");
Check((await cmcHistoryFeed.History(nativeHistoryToken.DetailKey!,"1d",default))!.ChartSource.StartsWith("CoinMarketCap"),"verified native exchange listing also uses CMC canonical ID");
var contractHistoryToken=(await cmcHistoryFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="bankr");
Check((await cmcHistoryFeed.History(contractHistoryToken.DetailKey!,"1d",default))!.ChartSource.StartsWith("CoinMarketCap"),"non-CMC listing resolves historical identity by exact contract and chain");
using var foreignHistoryClient=new HttpClient(new FixtureHandler{CmcHistory=true,ContractHistoryWrongChain=true});using var foreignHistoryFeed=new MarketFeed(foreignHistoryClient,null,"fixture-history-key");
var foreignToken=(await foreignHistoryFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="bankr");
Check(!(await foreignHistoryFeed.History(foreignToken.DetailKey!,"1d",default))!.ChartSource.StartsWith("CoinMarketCap"),"history rejects matching contract on another chain");
using var limitedHistoryClient=new HttpClient(new FixtureHandler{CmcHistory=true,CmcAllDenied=true});using var limitedHistoryFeed=new MarketFeed(limitedHistoryClient,null,"fixture-history-key");
var limitedToken=(await limitedHistoryFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");var limited=await limitedHistoryFeed.History(limitedToken.DetailKey!,"all",default);
Check(limited!.Prices.Length==2&&limited.Notes.Any(n=>n.Contains("365 days")),"limited CMC account falls back to one-year history with explicit label");
using var wrongHistoryClient=new HttpClient(new FixtureHandler{CmcHistory=true,WrongHistoryId=true,CoinDetailFixture=true});using var wrongHistoryFeed=new MarketFeed(wrongHistoryClient,null,"fixture-history-key");
var cmcWrongToken=(await wrongHistoryFeed.Snapshot(default)).Tokens.Single(t=>t.Source=="coinmarketcap");var wrongHistory=await wrongHistoryFeed.History(cmcWrongToken.DetailKey!,"1d",default);
Check(!wrongHistory!.ChartSource.StartsWith("CoinMarketCap")&&wrongHistory.Prices.All(p=>p.Price!=10m),"mismatched CMC project ID cannot populate chart");
using var searchHandler=new FastSearchFixture();using var searchClient=new HttpClient(searchHandler);using var indexedFeed=new MarketFeed(searchClient,null,"fixture-search-key");
await indexedFeed.QuickSearch("all","Indexed 1",1,default);
var catalogCalls=searchHandler.MapRequests;
var networkCatalog=await indexedFeed.NetworkCatalog("base",1,default);
Check(networkCatalog.Tokens.Any(t=>t.Symbol=="LAPTOP")&&networkCatalog.Tokens.Any(t=>t.ProjectId=="coingecko:catalog-only"),"network browser includes full indexed network catalog and secondary deployments, beyond global top listings");
Check(networkCatalog.Tokens.All(t=>t.Network=="base"&&t.DetailKey is {Length:64}&&t.Icon is not null),"network catalog issues exact-network registered identities and logo references");
await indexedFeed.NetworkCatalog("eth",1,default);await indexedFeed.NetworkCatalog("base",2,default);
Check(searchHandler.MapRequests==catalogCalls,"network switches and subsequent pages reuse the shared directory without provider scans");
Check((await indexedFeed.NetworkCatalog("eth",1,default)).Tokens.Count(t=>t.Name=="Surplus Intelligence")==1,"catalog combines identical deployment without duplicate projects");
var bnkrMatches=await indexedFeed.QuickSearch("all","BNKR",1,default);
Check(bnkrMatches.Tokens.Length==2&&bnkrMatches.Tokens[0].Name=="BankrCoin","active BankrCoin ranks ahead of inactive same-ticker Bankroll listing");
var named=await indexedFeed.QuickSearch("all","Hunter Biden laptop",1,default);
var exactName=await indexedFeed.QuickSearch("all","Laptop",1,default);
Check(exactName.Tokens.Single().Symbol=="LAPTOP","indexed name lookup resolves past the first directory page");
Check(searchHandler.MapRequests==2,"full directory index is shared across different typed queries");
var typo=await indexedFeed.QuickSearch("all","surplus inteligence",1,default);Check(typo.Tokens.Single().Name=="Surplus Intelligence","indexed search normalizes spaces and repeated letters");
Check((await indexedFeed.QuickSearch("all","surplus intelligence",1,default)).Tokens.Single().ProjectId=="coingecko:surplus-intelligence","same exact CMC and CoinGecko deployment is returned once with shared project identity");
var address="0x"+new string('a',40);var direct=await indexedFeed.QuickSearch("all",address,1,default);
Check(direct.Tokens.Length==1&&direct.Tokens[0].Address==address&&direct.Tokens[0].CoinMarketCapId==52042,"direct CMC metadata contract lookup preserves exact identity");
Check((await indexedFeed.QuickSearch("base",address,1,default)).Tokens.Length==0,"same address is not assigned to another network");
Check((await indexedFeed.QuickSearch("all","0x"+new string('b',40),1,default)).Tokens.Length==0,"wrong metadata address is rejected");
Check(searchHandler.MapRequests==2,"contract lookups never scan directory pages");
foreach(var term in new[]{"$catalog","Catalog Only Intelligence","catalog only inteligence","0xC52AEDEC3374422D7510E294CFAA90799595CBA3"}){
 var hit=await indexedFeed.QuickSearch("all",term,1,default);
 Check(hit.Tokens.Single().ProjectId=="coingecko:catalog-only"&&hit.Tokens.Single().ContractStatus=="confirmed","secondary catalog resolves name, ticker or exact contract: "+term);
}
var catalogLogoToken=(await indexedFeed.QuickSearch("all","catalog",1,default)).Tokens.Single();
Check(await indexedFeed.Image(catalogLogoToken.Icon!.Split('/').Last(),default) is not null,"logo falls back to exact CoinGecko project ID when pool metadata fails; public image request includes correct headers");
using var badLogoClient=new HttpClient(new FastSearchFixture{WrongCatalogLogo=true});using var badLogoFeed=new MarketFeed(badLogoClient,null,"fixture-key");
var badLogoToken=(await badLogoFeed.QuickSearch("base","catalog",1,default)).Tokens.Single();
Check(await badLogoFeed.Image(badLogoToken.Icon!.Split('/').Last(),default) is null,"same-symbol logo belonging to a different project is rejected");
Check((await indexedFeed.QuickSearch("eth","0xc52aedec3374422d7510e294cfaa90799595cba3",1,default)).Tokens.Length==0,"secondary contract search respects network");
var solContract="AbcDefghijkmnopqrstuvwxyz123456789ABCDEFGH";
Check((await indexedFeed.QuickSearch("solana",solContract,1,default)).Tokens.Single().ProjectId=="coingecko:case-sensitive","secondary non-EVM contract exact match");
Check((await indexedFeed.QuickSearch("solana",solContract.ToLowerInvariant(),1,default)).Tokens.Length==0,"secondary non-EVM contract is case sensitive");
Check((await indexedFeed.QuickSearch("all","0x0d01dc56dcaaca66ad901c959b4011ec",1,default)).Tokens.Single().ProjectId=="coingecko:hypercore-fixture","short hexadecimal chain identifiers use exact contract lookup");
using var progressiveHandler=new FastSearchFixture{GateSecondPage=true};using var progressiveClient=new HttpClient(progressiveHandler);using var progressiveFeed=new MarketFeed(progressiveClient,null,"fixture-key");
progressiveFeed.WarmSearchIndex();
try {
 var early=await progressiveFeed.QuickSearch("all","Indexed 1",1,default).WaitAsync(TimeSpan.FromSeconds(1));
 Check(early.Tokens.Length>0&&!progressiveHandler.DirectoryPageGate.Task.IsCompleted,"completed catalog pages become searchable while remaining provider pages are still pending");
} finally{progressiveHandler.DirectoryPageGate.TrySetResult();}
using var deploymentClient=new HttpClient(new FastSearchFixture{SecondaryDeployment=true});using var deploymentFeed=new MarketFeed(deploymentClient,null,"fixture-key");
var secondaryDeployment=await deploymentFeed.QuickSearch("base","Surplus",1,default);
Check(secondaryDeployment.Tokens.Single().Address=="0x"+new string('d',40)&&secondaryDeployment.Tokens.Single().Network=="base","network search resolves secondary deployment by exact catalog ID when primary map is on Ethereum");
using var statisticsHandler=new StatisticsFixture();using var statisticsClient=new HttpClient(statisticsHandler);using var statisticsFeed=new MarketFeed(statisticsClient,null,"fixture-statistics-key");
var statTokens=(await statisticsFeed.Page("all","coinbase",1,default)).Tokens;Check(statTokens.Length==3,"statistics fixture includes three distinct native exchange listings");
foreach(var statToken in statTokens){var figures=await statisticsFeed.Statistics(statToken.DetailKey!,default);Check(figures is {PriceUsd:100m,MarketCapUsd:1000m,FullyDilutedValuationUsd:2000m,Volume24hUsd:300m},"native exchange statistics resolve canonical identity: "+statToken.Symbol);}
Check(!statisticsHandler.MetadataRequested,"statistics do not depend on description or links metadata");
using var mismatchedStatClient=new HttpClient(new StatisticsFixture{WrongId=true});using var mismatchedStatFeed=new MarketFeed(mismatchedStatClient,null,"fixture-key");
var badStatsToken=(await mismatchedStatFeed.Page("all","coinbase",1,default)).Tokens[0];Check((await mismatchedStatFeed.Statistics(badStatsToken.DetailKey!,default))!.PriceUsd is null,"mismatched provider stats ID is rejected");
using var staleStatClient=new HttpClient(new StatisticsFixture{Stale=true});using var staleStatFeed=new MarketFeed(staleStatClient,null,"fixture-key");
var staleStatsToken=(await staleStatFeed.Page("all","coinbase",1,default)).Tokens[0];Check((await staleStatFeed.Statistics(staleStatsToken.DetailKey!,default))!.PriceUsd is null,"stale provider stats cannot appear as current");
using var cancelledHandler=new FastSearchFixture{SlowIndex=true};using var cancelledClient=new HttpClient(cancelledHandler);using var cancellationFeed=new MarketFeed(cancelledClient,null,"fixture-search-key");using var cancelledSearch=new CancellationTokenSource();
var abandoned=cancellationFeed.QuickSearch("all","Indexed prefix",1,cancelledSearch.Token);cancelledSearch.Cancel();
try{await abandoned;throw new Exception("cancelled search was accepted");}catch(OperationCanceledException){checks++;}
Check((await cancellationFeed.QuickSearch("all","Hunter Biden's Laptop",1,default)).Tokens.Single().Symbol=="LAPTOP"&&cancelledHandler.MapRequests==2,"cancelled typing request does not cancel or restart the shared index");
Console.WriteLine($"Passed {checks} market feed checks with HTTP fixtures. No live provider calls.");
sealed class FixtureHandler:HttpMessageHandler
{
 public bool ContractHistoryWrongChain{get;init;}public bool CmcHistory{get;init;}public bool CmcAllDenied{get;init;}public bool WrongHistoryId{get;init;}public bool SawDemoHeader{get;private set;}public bool DexFallback{get;init;}public bool SawCmcHeader{get;private set;}public bool ListingQuotes{get;init;}public bool StaleQuotes{get;init;}public bool MissingContracts{get;init;}public bool DirectoryDenied{get;init;}public bool CoinDetailFixture{get;init;}public bool HistoryDenied{get;init;}public bool FilterPump{get;init;}public bool BankrMetadata{get;init;}public bool WrongLogoAddress{get;init;}public bool ForgedRaster{get;init;}public bool FailBankr{get;init;}public bool PaginateCmc{get;init;}public bool LargeKraken{get;init;}public bool SawProHeader{get;private set;}public List<Uri> Requests{get;}=[];
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
 {
  lock(Requests)Requests.Add(request.RequestUri!);if(request.Headers.Authorization is not null||request.Headers.Contains("Cookie"))throw new Exception("credential leak");
  if(request.Headers.Contains("x-cg-demo-api-key")){if(request.RequestUri!.Host!="api.coingecko.com")throw new Exception("demo key host mismatch");SawDemoHeader=true;}
  if(request.Headers.Contains("x-cg-pro-api-key")){if(request.RequestUri!.Host!="pro-api.coingecko.com")throw new Exception("data key host mismatch");SawProHeader=true;}
  if(request.Headers.Contains("X-CMC_PRO_API_KEY")){if(request.RequestUri!.Host!="pro-api.coinmarketcap.com"||request.RequestUri.AbsolutePath.StartsWith("/public-api/"))throw new Exception("CMC key routing mismatch");SawCmcHeader=true;}
  if(CmcHistory&&request.RequestUri!.AbsolutePath.EndsWith("/quotes/historical")){
   if(!SawCmcHeader)throw new Exception("History key not attached");
   if(CmcAllDenied&&request.RequestUri.Query.Contains("time_start=1262304000"))return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
   var requestedId=long.Parse(request.RequestUri.Query.TrimStart('?').Split('&').Single(p=>p.StartsWith("id=")).Split('=')[1]);
   var recent=DateTimeOffset.UtcNow;object Q(DateTimeOffset at,decimal price)=>new{timestamp=at.ToString("O"),quote=new{USD=new{price}}};
   var body=JsonSerializer.Serialize(new{status=new{error_code=0},data=new Dictionary<string,object>{{requestedId.ToString(),new{id=WrongHistoryId?999:requestedId,quotes=new[]{Q(recent,20m),Q(recent.AddMinutes(-30),10m),Q(recent,20m),Q(recent,-1m),Q(recent.AddYears(1),30m)}}}}});
   return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(body,Encoding.UTF8,"application/json")});
  }
  string text=request.RequestUri!.Host switch{
   "pro-api.coinmarketcap.com"=>"""{"status":{"error_code":0},"data":[{"id":1027,"name":"Ether","symbol":"ETH","slug":"ethereum","platform":{"slug":"ethereum","token_address":"0xabc"},"quote":[{"symbol":"USD","price":123.45,"percent_change_24h":2.5,"market_cap":500}]}]}""",
   "api.kraken.com"=>"""{"error":[],"result":{"XXBT":{"altname":"XBT","aclass":"currency","status":"enabled"}}}""",
   "api.dexscreener.com"=>"[]",
   "api.bankr.bot"=>"""{"launches":[{"status":"deployed","tokenName":"Bankr launch","tokenSymbol":"BNKR","chain":"base","tokenAddress":"0x123","imageUri":"https://attacker.invalid/secret"}]}""",
   "frontend-api-v3.pump.fun"=>"""[{"mint":"11111111111111111111111111111111","name":"Pump launch","symbol":"PUMP","image_uri":"https://ipfs.io/ipfs/bafyFixture","usd_market_cap":50}]""",
   "api.coingecko.com"=>"""[{"id":"ethereum","image":{"small":"https://coin-images.coingecko.com/platform.png"}},{"id":"unsupported","name":"Unsupported platform"}]""",
   "api.geckoterminal.com" when request.RequestUri.AbsolutePath.EndsWith("/networks")=>"""{"data":[{"id":"eth","attributes":{"name":"Ethereum","coingecko_asset_platform_id":"ethereum"}},{"id":"ethereum-copy","attributes":{"name":"Ethereum copy","coingecko_asset_platform_id":"ethereum"}}],"links":{"next":null}}""",
   "api.geckoterminal.com" when request.RequestUri.AbsolutePath.EndsWith("/search/pools")=>"""{"data":[{"id":"eth_0xpool","attributes":{"name":"Exact / Other","address":"0xpool","base_token_price_usd":"1"},"relationships":{"base_token":{"data":{"id":"exact"}},"quote_token":{"data":{"id":"other"}}}}],"included":[{"id":"exact","type":"token","attributes":{"name":"Exact","symbol":"EX","address":"0x1111111111111111111111111111111111111111"}},{"id":"other","type":"token","attributes":{"name":"Other","symbol":"OTHER","address":"0x2222222222222222222222222222222222222222"}}]}""",
   "api.geckoterminal.com" or "pro-api.coingecko.com"=>"""{"data":[{"id":"arbitrum_nova_0xpool","attributes":{"name":"TOK / WETH","address":"0xpool","base_token_price_usd":"0.25","market_cap_usd":null,"price_change_percentage":{"h24":"-2"}},"relationships":{"base_token":{"data":{"id":"token-1"}}}}],"included":[{"id":"token-1","type":"token","attributes":{"name":"Token","symbol":"TOK","address":"0xtoken"}}]}""",
   "s2.coinmarketcap.com" or "coin-images.coingecko.com" or "ipfs.io" or "ipfs.filebase.io"=>"png-fixture",
   _=>throw new Exception("unexpected host")};
  if(request.RequestUri.AbsolutePath.Contains("/networks/eth/pools"))text=text.Replace("arbitrum_nova","eth");
  if(request.RequestUri.AbsolutePath.EndsWith("/tokens/0x123/info"))text="""{"data":{"attributes":{"address":"0x123","image_url":"https://coin-images.coingecko.com/bankr.png"}}}""";
  if(request.RequestUri.AbsolutePath.EndsWith("/cryptocurrency/map"))text="""{"status":{"error_code":0},"data":[{"id":42044,"name":"Hunter Biden's Laptop","symbol":"LAPTOP","slug":"hunter-biden-s-laptop","platform":{"slug":"base","token_address":"0xreal"}}]}""";
  if(BankrMetadata&&request.RequestUri.Host=="api.bankr.bot")text=text.Replace("https://attacker.invalid/secret","ipfs://bafyFixture").Replace("imageUri","metadataUri");
  if(BankrMetadata&&request.RequestUri.Host=="ipfs.filebase.io")text="""{"image":"https://coin-images.coingecko.com/bankr.png"}""";
  if(WrongLogoAddress&&request.RequestUri.AbsolutePath.EndsWith("/tokens/0x123/info"))text=text.Replace("0x123","0xwrong");
  if(PaginateCmc&&request.RequestUri.Host=="pro-api.coinmarketcap.com") {
   var count=request.RequestUri.Query.Contains("start=101")?1:100;var later=count==1;
   text=JsonSerializer.Serialize(new {status=new{error_code=0},data=Enumerable.Range(0,count).Select(i=>new{id=i+1,name=later?"Later Token":"Token "+i,symbol=later?"LATER":"T"+i,slug="token-"+i,platform=new{slug=later?"base":"ethereum",token_address="0x"+i}})});
  }
  if(StaleQuotes&&request.RequestUri.Host=="pro-api.coinmarketcap.com")text=text.Replace("\"price\":123.45","\"price\":null");
  if(CoinDetailFixture&&request.RequestUri.Host=="pro-api.coinmarketcap.com"&&request.RequestUri.AbsolutePath.EndsWith("/cryptocurrency/info"))text="""{"status":{"error_code":0},"data":{"1027":{"id":1027,"slug":"ethereum","description":"Ethereum reference","urls":{"website":["https://ethereum.org/"],"twitter":["https://x.com/ethereum"],"explorer":["https://127.0.0.1/private"]}}}}""";
  if(CmcHistory&&request.RequestUri.Host=="pro-api.coinmarketcap.com"&&request.RequestUri.AbsolutePath.EndsWith("/cryptocurrency/info")&&request.RequestUri.Query.Contains("address="))text=JsonSerializer.Serialize(new{data=new Dictionary<string,object>{{"37545",new{id=37545,platform=new{slug=ContractHistoryWrongChain?"ethereum":"base",token_address="0x123"}}}}});
  if(CoinDetailFixture&&request.RequestUri.AbsolutePath.EndsWith("/listings/latest"))text=JsonSerializer.Serialize(new{data=new[]{new{id=1027,name="Ether",symbol="ETH",slug="ethereum",platform=new{slug="ethereum",token_address="0xabc"},quote=new[]{new{symbol="USD",price=125m,market_cap=1000m,fully_diluted_market_cap=2000m,volume_24h=300m,last_updated=DateTimeOffset.UtcNow}}}}});
  if(CoinDetailFixture&&request.RequestUri.AbsolutePath.EndsWith("/quotes/latest"))text=JsonSerializer.Serialize(new{data=new[]{new{id=1027,quote=new[]{new{symbol="USD",price=125m,market_cap=1000m,fully_diluted_market_cap=2000m,volume_24h=300m,last_updated=DateTimeOffset.UtcNow}}}}});
  if(CoinDetailFixture&&request.RequestUri.Host=="api.coingecko.com"&&request.RequestUri.AbsolutePath=="/api/v3/coins/ethereum")text="""{"id":"ethereum","market_data":{"current_price":{"usd":125},"market_cap":{"usd":1000},"fully_diluted_valuation":{"usd":2000},"total_volume":{"usd":300}},"platforms":{},"links":{"blockchain_site":["https://etherscan.io/"]}}""";
  if(CoinDetailFixture&&request.RequestUri.AbsolutePath.EndsWith("/market_chart"))text=JsonSerializer.Serialize(new{prices=new[]{new[]{(decimal)DateTimeOffset.UtcNow.AddMinutes(-30).ToUnixTimeMilliseconds(),120m},new[]{(decimal)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),125m}}});
  if(CoinDetailFixture&&request.RequestUri.AbsolutePath.EndsWith("/ohlc"))text=JsonSerializer.Serialize(new[]{new[]{(decimal)DateTimeOffset.UtcNow.AddDays(-365).ToUnixTimeMilliseconds(),100m,200m,50m,120m},new[]{(decimal)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),120m,150m,80m,125m}});
  if(HistoryDenied&&request.RequestUri.AbsolutePath.EndsWith("/market_chart"))return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
  if(FilterPump&&request.RequestUri.Host=="pro-api.coinmarketcap.com")text="""{"data":[{"id":1,"name":"Pump token","symbol":"PUMPISH","slug":"pumpish","platform":{"slug":"solana","token_address":"KnownMintpump"}},{"id":2,"name":"Other token","symbol":"OTHER","slug":"other","platform":{"slug":"solana","token_address":"OtherMint"}},{"id":3,"name":"Tagged launch","symbol":"TAG","slug":"tagged","tags":[{"slug":"pump-fun-ecosystem"}],"platform":{"slug":"solana","token_address":"OlderMint"}}]}""";
  if(LargeKraken&&request.RequestUri.Host=="api.kraken.com")text=JsonSerializer.Serialize(new{error=Array.Empty<string>(),result=Enumerable.Range(0,501).ToDictionary(i=>"ASSET"+i,i=>new{altname="ASSET"+i,status="enabled"})});
  if(FailBankr&&request.RequestUri.Host=="api.bankr.bot")return Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests));
  if(MissingContracts&&request.RequestUri.Host=="pro-api.coinmarketcap.com")text=request.RequestUri.AbsolutePath.EndsWith("/cryptocurrency/info")?
   """{"data":{"100":{"slug":"fixture-asset","contract_address":[{"contract_address":"0x1111111111111111111111111111111111111111","platform":{"coin":{"slug":"ethereum"}}},{"contract_address":"0x2222222222222222222222222222222222222222","platform":{"coin":{"slug":"base"}}}]},"101":{"slug":"unrelated","contract_address":[{"contract_address":"0xBAD","platform":{"coin":{"slug":"ethereum"}}}]}}}""":
   """{"data":[{"id":100,"slug":"fixture-asset","name":"Fixture","symbol":"FX","platform":null}]}""";
  if(DirectoryDenied&&request.RequestUri.AbsolutePath.EndsWith("/coins/list"))return Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests));
  if(request.RequestUri.AbsolutePath.EndsWith("/coins/list"))text="""[{"id":"fixture-ether","name":"Ether","symbol":"eth","platforms":{"ethereum":"0xAbC"}},{"id":"different-asset","name":"Imitation","symbol":"TOK","platforms":{"arbitrum_nova":"0xtoken"}}]""";
  if(ListingQuotes&&request.RequestUri.AbsolutePath.EndsWith("/simple/price"))text=JsonSerializer.Serialize(new{status=new{error_code=0},data=new[]{new{slug="ethereum",quotes=new[]{new{symbol="USD",price=123m,last_updated=DateTimeOffset.UtcNow.AddMinutes(StaleQuotes?-20:0)}}},new{slug="imitation",quotes=new[]{new{symbol="USD",price=999m,last_updated=DateTimeOffset.UtcNow}}}}});
  if(ListingQuotes&&request.RequestUri.AbsolutePath.EndsWith("/quotes/latest"))text=JsonSerializer.Serialize(new{data=new[]{new{id=1027,slug="ethereum",quote=new[]{new{symbol="USD",price=123m,market_cap=1000m,fully_diluted_market_cap=2000m,volume_24h=300m,last_updated=DateTimeOffset.UtcNow.AddMinutes(StaleQuotes?-20:0)}}}}});
  if(ListingQuotes&&request.RequestUri.AbsolutePath.EndsWith("/AssetPairs"))text="""{"error":[],"result":{"XXBTZUSD":{"wsname":"XBT/USD"}}}""";
  if(ListingQuotes&&request.RequestUri.AbsolutePath.EndsWith("/Ticker"))text="""{"error":[],"result":{"XXBTZUSD":{"c":["60000","1"]}}}""";
  if(ListingQuotes&&request.RequestUri.AbsolutePath.Contains("/tokens/multi/"))text=request.RequestUri.AbsolutePath.Contains("/base/")?"""{"data":[{"id":"base_0x123","attributes":{"address":"0x123","price_usd":"2"}},{"id":"eth_0x123","attributes":{"address":"0x123","price_usd":"999"}}]}""":"""{"data":[{"id":"arbitrum_nova_0xtoken","attributes":{"address":"0xtoken","price_usd":"3"}}]}""";
  if(DexFallback&&request.RequestUri.AbsolutePath.Contains("/base/tokens/multi/"))text="{\"data\":[]}";
  if(DexFallback&&request.RequestUri.Host=="api.dexscreener.com")text="""[{"chainId":"ethereum","baseToken":{"address":"0x123"},"priceUsd":"999","liquidity":{"usd":999999}},{"chainId":"base","baseToken":{"address":"0xwrong"},"priceUsd":"777","liquidity":{"usd":888888}},{"chainId":"base","baseToken":{"address":"0x123"},"priceUsd":"5","liquidity":{"usd":10}},{"chainId":"base","baseToken":{"address":"0x123"},"priceUsd":"8","liquidity":{"usd":1}}]""";
  var response=new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(text,Encoding.UTF8,"application/json")};
  if(request.RequestUri.Host is "s2.coinmarketcap.com" or "coin-images.coingecko.com" or "ipfs.io" || (request.RequestUri.Host=="ipfs.filebase.io"&&!BankrMetadata)) {response.Content=new ByteArrayContent(ForgedRaster?Encoding.UTF8.GetBytes("<svg><script>bad()</script></svg>"):new byte[]{137,80,78,71,13,10,26,10});response.Content.Headers.ContentType=new("image/png");}
  return Task.FromResult(response);
 }
}

sealed class PriceFixture:HttpMessageHandler {
 public int Calls;public bool WrongAddress,Stale,KrakenFallback;
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
  Calls++;var address=WrongAddress?"0xwrong":request.RequestUri!.Segments.Last();
  var at=DateTimeOffset.UtcNow.AddMinutes(Stale?-10:0).ToUnixTimeSeconds();
  if(KrakenFallback&&request.RequestUri!.Host=="api.coingecko.com")return Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests));
  if(KrakenFallback&&request.RequestUri!.Host=="api.kraken.com")return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("{\"error\":[],\"result\":{\"XETHZUSD\":{\"c\":[\"2999\",\"1\"]}}}",Encoding.UTF8,"application/json")});
  var body=request.RequestUri!.AbsolutePath.EndsWith("/simple/price")?JsonSerializer.Serialize(new {ethereum=new {usd=3000,last_updated_at=at},bitcoin=new {usd=60000,last_updated_at=at}}):JsonSerializer.Serialize(new {data=new {attributes=new {address,price_usd="2"}}});
  return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(body,Encoding.UTF8,"application/json")});
 }
}

sealed class ContractFallbackFixture:HttpMessageHandler {
 public bool WrongChain,WrongContract,DexWorks,SlowGecko,GeckoCancelled;
 static async Task<HttpResponseMessage> Slow(CancellationToken token){await Task.Delay(10000,token);return new(HttpStatusCode.TooManyRequests);}
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
  if(request.RequestUri!.Host.Contains("gecko")){
   if(SlowGecko){token.Register(()=>GeckoCancelled=true);return Slow(token);}
   return Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests));
  }
  if(request.RequestUri.Host=="api.dexscreener.com")return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(DexWorks?"[{\"chainId\":\"ethereum\",\"baseToken\":{\"address\":\"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48\"},\"priceUsd\":\"0.996\",\"liquidity\":{\"usd\":10}}]":"[]",Encoding.UTF8,"application/json")});
  if(DexWorks)return Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests));
  if(request.Headers.Contains("X-CMC_PRO_API_KEY")&&request.RequestUri.Host!="pro-api.coinmarketcap.com")throw new Exception("key leaked");
  var body=request.RequestUri.AbsolutePath.EndsWith("/cryptocurrency/info")?
   JsonSerializer.Serialize(new{status=new{error_code=0},data=new Dictionary<string,object>{{"3408",new{id=3408,platform=new{slug=WrongChain?"base":"ethereum",token_address=WrongContract?"0xwrong":"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"}}}}}):
   JsonSerializer.Serialize(new{status=new{error_code=0},data=new[]{new{id=3408,quotes=new[]{new{symbol="USD",price=0.997m,last_updated=DateTimeOffset.UtcNow}}}}});
  return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(body,Encoding.UTF8,"application/json")});
 }
}

sealed class PoolQuoteFixture:HttpMessageHandler {
 public bool WrongToken;
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
  if(request.RequestUri!.Host!="api.geckoterminal.com")return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
  var body=request.RequestUri.AbsolutePath.Contains("/tokens/")?"{\"data\":{\"attributes\":{\"address\":\"0xsifi\",\"price_usd\":null},\"relationships\":{\"top_pools\":{\"data\":[{\"id\":\"base_0xpool\"}]}}}}":
   JsonSerializer.Serialize(new{data=new{id="base_0xpool",attributes=new{base_token_price_usd="0.0002",quote_token_price_usd="2000"},relationships=new{base_token=new{data=new{id=WrongToken?"base_0xother":"base_0xsifi"}},quote_token=new{data=new{id="base_0xweth"}}}}});
  return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(body,Encoding.UTF8,"application/json")});
 }
}

sealed class ExchangeFixture:HttpMessageHandler {
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
  if(request.Headers.Authorization is not null||request.Headers.Contains("X-CMC_PRO_API_KEY"))throw new Exception("private credentials must not reach public exchange feeds");
  var body=request.RequestUri!.AbsolutePath switch {
   "/v2/exchange-rates"=>"""{"data":{"currency":"USD","rates":{"ETH":"0.0005","USDT":"2"}}}""",
   "/products"=>"""[{"id":"ETH-USD","base_currency":"ETH","quote_currency":"USD","status":"online"},{"id":"ETH-EUR","base_currency":"ETH","quote_currency":"EUR","status":"online"},{"id":"OLD-USD","base_currency":"OLD","status":"offline"}]""",
   "/api/v3/exchangeInfo"=>"""{"symbols":[{"symbol":"ETHUSDT","baseAsset":"ETH","quoteAsset":"USDT","status":"TRADING","isSpotTradingAllowed":true},{"symbol":"OLDUSDT","baseAsset":"OLD","quoteAsset":"USDT","status":"BREAK"}]}""",
   "/api/v3/ticker/price"=>"""[{"symbol":"ETHUSDT","price":"2002"}]""",
   _=>throw new Exception("unexpected exchange endpoint")};
  return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(body,Encoding.UTF8,"application/json")});
 }
}

sealed class OfflineNetworkFixture:HttpMessageHandler {
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)=>Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
}

sealed class FastSearchFixture:HttpMessageHandler {
 public int MapRequests;public bool GateSecondPage{get;init;}public TaskCompletionSource DirectoryPageGate=new(TaskCreationOptions.RunContinuationsAsynchronously);public bool SecondaryDeployment{get;init;}public bool WrongCatalogLogo{get;init;}public bool SlowIndex{get;init;}
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
  if(request.RequestUri!.Host=="coin-images.coingecko.com"){
   if(request.Headers.Contains("X-CMC_PRO_API_KEY")||!request.Headers.UserAgent.Any()||!request.Headers.Accept.Any(a=>a.MediaType=="image/png"))throw new Exception("Invalid public image headers");
   var image=new ByteArrayContent(new byte[]{137,80,78,71,13,10,26,10});image.Headers.ContentType=new("image/png");return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=image});
  }
  if(request.RequestUri!.Host=="api.coingecko.com"){
   if(request.Headers.Contains("X-CMC_PRO_API_KEY"))throw new Exception("CMC credential leaked to catalog");
   if(request.RequestUri.AbsolutePath.EndsWith("/search"))return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(new{coins=new[]{new{id=WrongCatalogLogo?"unrelated-project":"catalog-only",large="https://coin-images.coingecko.com/catalog.png"}}}),Encoding.UTF8,"application/json")});
   return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(new[]{new{id="hypercore-fixture",name="Hypercore Fixture",symbol="HCF",platforms=new Dictionary<string,string>{{"hyperliquid","0x0d01dc56dcaaca66ad901c959b4011ec"}}},new{id="surplus-intelligence",name="Surplus Intelligence",symbol="surplus",platforms=new Dictionary<string,string>{{"ethereum","0x"+new string('a',40)}}},new{id="catalog-only",name="Catalog Only Intelligence",symbol="catalog",platforms=new Dictionary<string,string>{{"base","0xc52aedec3374422d7510e294cfaa90799595cba3"}}},new{id="case-sensitive",name="Case Sensitive",symbol="CASE",platforms=new Dictionary<string,string>{{"solana","AbcDefghijkmnopqrstuvwxyz123456789ABCDEFGH"}}}}),Encoding.UTF8,"application/json")});
  }
  if(request.RequestUri!.Host!="pro-api.coinmarketcap.com"||!request.Headers.Contains("X-CMC_PRO_API_KEY"))throw new Exception("Fast search key routing mismatch");
  object body;
  if(request.RequestUri.AbsolutePath.EndsWith("/map")){
   MapRequests++;var first=request.RequestUri.Query.Contains("start=1&");
   var entries=first?Enumerable.Range(1,5000).Select(i=>(object)new{id=i,name="Indexed "+i,symbol="I"+i,slug="indexed-"+i}).ToArray():
    new object[]{new{id=54918,name="Bankroll Network",symbol="BNKR",slug="bankroll-network",is_active=0,rank=0},new{id=37545,name="BankrCoin",symbol="BNKR",slug="bankr-coin",is_active=1,rank=300},new{id=42044,name="Hunter Biden's Laptop",symbol="LAPTOP",slug="hunter-biden-s-laptop",platform=new{slug="base",token_address="0x"+new string('c',40)}},new{id=52042,name="Surplus Intelligence",symbol="Surplus",slug="surplus-intelligence",platform=new{slug="ethereum",token_address="0x"+new string('a',40)}}};
   body=new{status=new{error_code=0},data=entries};
  }else if(SecondaryDeployment&&request.RequestUri.Query.Contains("id="))body=new{status=new{error_code=0},data=new Dictionary<string,object>{{"52042",new{id=52042,name="Surplus Intelligence",symbol="Surplus",slug="surplus-intelligence",contract_address=new[]{new{contract_address="0x"+new string('d',40),platform=new{coin=new{slug="base"}}}}}}}};
  else body=new{status=new{error_code=0},data=new Dictionary<string,object>{{"42",new{id=42,name="Surplus Intelligence",symbol="Surplus",slug="surplus-intelligence",contract_address=new[]{new{contract_address="0x"+new string('a',40),platform=new{coin=new{slug="ethereum"}}}}}}}};
  var response=new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(body),Encoding.UTF8,"application/json")};
  async Task<HttpResponseMessage> Delayed(){await Task.Delay(50,token);return response;}
  async Task<HttpResponseMessage> Gated(){await DirectoryPageGate.Task.WaitAsync(token);return response;}
  if(GateSecondPage&&request.RequestUri.AbsolutePath.EndsWith("/map")&&request.RequestUri.Query.Contains("start=5001"))return Gated();
  return SlowIndex?Delayed():Task.FromResult(response);
 }
}

sealed class StatisticsFixture:HttpMessageHandler{
 public bool WrongId{get;init;}public bool Stale{get;init;}public bool MetadataRequested;
 protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
  var u=request.RequestUri!;object body;
  if(u.Host=="api.exchange.coinbase.com")body=new[]{new{id="SOL-USD",base_currency="SOL",quote_currency="USD",status="online",trading_disabled=false},new{id="ETH-USD",base_currency="ETH",quote_currency="USD",status="online",trading_disabled=false},new{id="BTC-USD",base_currency="BTC",quote_currency="USD",status="online",trading_disabled=false}};
  else if(u.Host=="api.coinbase.com")body=new{data=new{currency="USD",rates=new Dictionary<string,string>{{"SOL","0.01"},{"ETH","0.001"},{"BTC","0.00001"}}}};
  else if(u.Host=="pro-api.coinmarketcap.com"&&u.AbsolutePath.EndsWith("/quotes/latest")){
   if(!request.Headers.Contains("X-CMC_PRO_API_KEY"))throw new Exception("Statistics key missing");
   var id=long.Parse(u.Query.TrimStart('?').Split('&').Single(x=>x.StartsWith("id=")).Split('=')[1]);
   body=new{data=new Dictionary<string,object>{{id.ToString(),new{id=WrongId?999999:id,quote=new{USD=new{price=100m,market_cap=1000m,fully_diluted_market_cap=2000m,volume_24h=300m,last_updated=DateTimeOffset.UtcNow.AddHours(Stale?-1:0)}}}}}};
  }else{MetadataRequested|=u.AbsolutePath.Contains("/info");return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));}
  return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(JsonSerializer.Serialize(body),Encoding.UTF8,"application/json")});
 }
}
