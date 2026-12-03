using System.Text.Json;

public sealed partial class MarketFeed
{
    async Task<MarketToken[]> ExchangeListings(string source,CancellationToken token)
    {
        var ratesRoot=await CoinJson("https://api.coinbase.com/v2/exchange-rates?currency=USD",20,token);
        var data=Child(ratesRoot,"data");if(Text(data,"currency")!="USD")throw new InvalidDataException();var rates=Child(data,"rates");
        decimal? Usd(string asset)=>asset=="USD"?1m:Number(rates,asset) is >0?1m/Number(rates,asset):null;
        var now=DateTimeOffset.UtcNow;var rows=new List<MarketToken>();
        void Add(string symbol,string product,decimal? price){
            if(string.IsNullOrWhiteSpace(symbol)||symbol.Length>30||product.Length>100||symbol.Any(char.IsControl)||product.Any(char.IsControl))return;
            // Only these native identities are explicit; exchange symbols do not establish token contracts.
            var network=symbol switch{"BTC"=>"bitcoin","ETH"=>"eth","SOL"=>"solana",_=>"unknown"};
            var url=source=="coinbase"?"https://www.coinbase.com/advanced-trade/spot/"+Uri.EscapeDataString(product):"https://www.binance.com/en/trade/"+Uri.EscapeDataString(product);
            var name=symbol switch{"BTC"=>"Bitcoin","ETH"=>"Ethereum","SOL"=>"Solana",_=>symbol};
            rows.Add(new(source,network,name,symbol,"",price,null,null,url,KrakenLogo(symbol=="BTC"?"XBT":symbol),now));
        }
        if(source=="coinbase"){
            var products=await CoinJson("https://api.exchange.coinbase.com/products",3600,token);
            if(products.ValueKind!=JsonValueKind.Array)throw new InvalidDataException();
            foreach(var group in Rows(products).Where(p=>Text(p,"status")=="online"&&Child(p,"trading_disabled").ValueKind!=JsonValueKind.True).GroupBy(p=>Text(p,"base_currency"))){
                var product=group.OrderByDescending(p=>Text(p,"quote_currency")=="USD").First();Add(group.Key,Text(product,"id"),Usd(group.Key));
            }
        }else {
            var catalog=await CoinJson("https://data-api.binance.vision/api/v3/exchangeInfo?showPermissionSets=false",3600,token);
            var prices=await CoinJson("https://data-api.binance.vision/api/v3/ticker/price",20,token);
            if(Child(catalog,"symbols").ValueKind!=JsonValueKind.Array||prices.ValueKind!=JsonValueKind.Array)throw new InvalidDataException();
            var tickers=Rows(prices).GroupBy(p=>Text(p,"symbol")).ToDictionary(g=>g.Key,g=>Number(g.First(),"price"));
            foreach(var group in Rows(Child(catalog,"symbols")).Where(p=>Text(p,"status")=="TRADING"&&Child(p,"isSpotTradingAllowed").ValueKind!=JsonValueKind.False).GroupBy(p=>Text(p,"baseAsset"))){
                var products=group.OrderByDescending(p=>Text(p,"quoteAsset")=="USDT");JsonElement selected=products.First();decimal? value=null;
                foreach(var product in products)if(tickers.TryGetValue(Text(product,"symbol"),out var last)&&last is >0&&Usd(Text(product,"quoteAsset")) is decimal rate){selected=product;value=last*rate;break;}
                Add(group.Key,group.Key+"_"+Text(selected,"quoteAsset"),value);
            }
        }
        return rows.OrderBy(t=>t.Symbol).ToArray();
    }
}
