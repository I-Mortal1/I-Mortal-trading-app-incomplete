using System.Security.Cryptography;
int checks=0;void Check(bool ok,string message){if(!ok)throw new Exception(message);checks++;}
var path=Path.Combine(Path.GetTempPath(),"imortal-transactions-"+Guid.NewGuid().ToString("N"));var key=RandomNumberGenerator.GetBytes(32);var at=DateTimeOffset.UtcNow.AddMinutes(-2);
try {
 using(var store=new AccountTransactions(path,key)) {
  foreach(var type in AccountTransactions.Types)store.Record("account-a",new(type,type,"pending","ethereum","ETH","0.125",type=="receive"?"in":"out","receipt-"+type,at,at));
  Check(store.Read("account-a",new()).Transactions.Length==6,"all six transaction sources in one history");
  Check(store.Read("account-b",new()).Transactions.Length==0,"account isolation");
  var first=store.Read("account-a",new(1,"send")).Transactions.Single();store.Record("account-a",first);Check(store.Read("account-a",new()).Transactions.Length==6,"receipt replay does not duplicate");
  store.Record("account-a",first with{Status="confirmed",UpdatedAt=at.AddMinutes(1)});Check(store.Read("account-a",new(1,"send")).Transactions.Single().Status=="confirmed","pending receipt reconciles");
  try{store.Record("account-a",first with{Amount="999"});throw new Exception("accepted identity replacement");}catch(InvalidOperationException){checks++;}
  try{store.Record("account-a",first with{Status="failed",UpdatedAt=at.AddMinutes(2)});throw new Exception("accepted terminal status replacement");}catch(InvalidOperationException){checks++;}
  for(int i=0;i<51;i++)store.Record("account-a",first with{Id="more-"+i,Reference="more-"+i});
  Check(store.Read("account-a",new()).HasMore&&store.Read("account-a",new(2)).Transactions.Length==7,"history paginates without dropping receipts");
 }
 using(var store=new AccountTransactions(path,key))Check(store.Read("account-a",new()).Transactions.Length==50,"encrypted history survives reopen");
 Check(!File.ReadAllText(Directory.GetFiles(path,"*.enc").Single()).Contains("receipt-send"),"receipt data not plaintext on disk");
 using(var wrong=new AccountTransactions(path,RandomNumberGenerator.GetBytes(32)))try{wrong.Read("account-a",new());throw new Exception("accepted incorrect key");}catch(CryptographicException){checks++;}

 try{PortfolioAccounting.Identity("eth",new string('A',32));throw new Exception("accepted Solana mint on Ethereum");}catch(ArgumentException){checks++;}
 var now=DateTimeOffset.UtcNow;
 AccountTransaction Receipt(string id,string type,long sequence,decimal quantity,decimal? value,decimal? fee,string asset="native",decimal? transferred=null)=>
  new(id,type,"confirmed","eth",asset,quantity.ToString(System.Globalization.CultureInfo.InvariantCulture),type=="receive"?"in":"out","receipt-"+id,at,at,
   Accounting:new(sequence,[new("eth",asset,"ETH",quantity)],value,fee,transferred));
 var bought=Receipt("buy-a","buy",1,2,200,2);var sold=Receipt("sell-a","sell",2,1,150,1);
 try{PortfolioAccounting.Validate(bought with{Amount="999"});throw new Exception("accepted mismatched receipt amount");}catch(ArgumentException){checks++;}
 var price=new PositionPrice("eth","native",150,now);
 var position=PortfolioAccounting.Positions([bought,sold],[price],now).Single();
 Check(position.Balance==1&&position.BasisUsd==101&&position.AverageCostUsd==101,"weighted average remaining basis includes acquisition fee");
 Check(position.RealizedUsd==48&&position.UnrealisedUsd==49&&position.TotalReturnUsd==97,"sale fees and removed basis reconcile without double counting");
 Check(PortfolioAccounting.Positions([bought with{Status="pending"}],[],now).Length==0,"pending receipts never become holdings");
 Check(PortfolioAccounting.Positions([bought],[price with{ObservedAt=now.AddMinutes(-2)}],now).Single().BalanceUsd is null,"stale prices never value holdings");
 Check(PortfolioAccounting.Positions([bought],[price with{Network="base"}],now).Single().BalanceUsd is null,"same token on another network cannot supply valuation");
 var unknown=Receipt("deposit","receive",1,2,null,0);
 var missing=PortfolioAccounting.Positions([unknown],[price],now).Single();
 Check(missing.Balance==2&&missing.AverageCostUsd is null&&missing.UnrealisedUsd is null,"unknown deposit basis is not treated as zero");
 var known=unknown with{Accounting=unknown.Accounting! with{TransferredCostBasisUsd=100}};
 Check(PortfolioAccounting.Positions([known],[price],now).Single().UnrealisedUsd==200,"independently supplied carry-in basis is retained");
 var send=Receipt("sent","send",2,1,null,0);
 Check(PortfolioAccounting.Positions([bought,send],[price],now).Single().RealizedUsd==0,"outbound transfer does not manufacture sale proceeds");
 Check(PortfolioAccounting.Positions([sold],[price],now).Single().Balance is null,"missing acquisition history cannot report an invented negative balance");
 var legacyPosition=PortfolioAccounting.Positions([bought,sold with{Accounting=null}],[price],now).Single();
 Check(legacyPosition.Balance is null && legacyPosition.AverageCostUsd is null && legacyPosition.EntryPriceUsd is null,"legacy unreconciled receipts make balances and cost fields unknown");
 try{PortfolioAccounting.Positions([bought,sold with{Accounting=sold.Accounting! with{Sequence=1}}],[price],now);throw new Exception("accepted duplicate accounting sequence");}catch(InvalidOperationException){checks++;}
 var start=now.AddHours(-1);var flows=new[]{new PortfolioValuation(start,100,100),new PortfolioValuation(start.AddMinutes(30),160,150),new PortfolioValuation(now,170,150)};
 var performance=PortfolioAccounting.Performance([bought,sold],flows,[price],"1h",now);
 Check(performance.PeriodPnlUsd==20&&performance.PeriodReturnPercent==16,"Modified Dietz removes deposits and weights their timing");
 Check(performance.Metrics.TotalReturnUsd==97,"book returns remain separate from flow-adjusted period returns");
 Check(PortfolioAccounting.Performance([],flows[..2],[],"all",now).PeriodPnlUsd is null,"old valuation is not presented as current PnL");
 Check(PortfolioAccounting.Performance([],flows,[],"1w",now).PeriodReturnPercent is null,"missing period baseline never presents another range's return");
 var dense=Enumerable.Range(0,3000).Select(i=>new PortfolioValuation(now.AddSeconds(-2999+i),i==1500?999999:i,0)).ToArray();
 var denseChart=PortfolioAccounting.Performance([],dense,[],"all",now).History;
 Check(denseChart.Length<=1026&&denseChart.Max(v=>v.ValueUsd)==999999&&denseChart[0]==dense[0]&&denseChart[^1]==dense[^1],"bounded charts preserve real extrema and endpoints");
 try{PortfolioAccounting.Performance([],new[]{flows[0],flows[0]},[],"all",now);throw new Exception("accepted duplicate snapshot");}catch(ArgumentException){checks++;}
 var usdc="0x"+new string('a',40);
 var swap=new AccountTransaction("swap-a","swap","confirmed","eth","ETH","0.5","exchange","swap-proof",at,at,
  Accounting:new(3,[new("eth","native","ETH",0.5m),new("eth",usdc,"USDC",80)],80,2));
 var swapPositions=PortfolioAccounting.Positions([bought,sold,swap],[price,new("eth",usdc,1,now)],now);
 Check(swapPositions.Single(p=>p.AssetRef==usdc).BasisUsd==82,"swap fee allocated once to output basis");
 Check(swapPositions.Single(p=>p.AssetRef=="native").RealizedUsd==77.5m,"swap input realizes proceeds against exact remaining basis");
 using(var store=new AccountTransactions(path,key)){
  store.Record("portfolio-account",bought);store.Record("portfolio-account",sold);
  var portfolioFile=Path.Combine(path,Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("portfolio-account")))+".transactions.enc");
  var beforeReplay=SHA256.HashData(File.ReadAllBytes(portfolioFile));
  store.Record("portfolio-account",sold with{Accounting=sold.Accounting! with{Movements=sold.Accounting.Movements.ToArray()}});
  Check(beforeReplay.SequenceEqual(SHA256.HashData(File.ReadAllBytes(portfolioFile))),"replayed accounting receipt causes no disk rewrite");
  foreach(var v in flows)store.RecordValuation("portfolio-account",v);
  Check(store.Performance("portfolio-account","1h",[price],now).PeriodPnlUsd==20,"performance reads encrypted receipt and valuation store");
  Check(store.Positions("unrelated-account",[price],now).Length==0,"portfolio endpoints cannot cross accounts");
  try{store.Record("portfolio-account",sold with{Accounting=sold.Accounting! with{NotionalUsd=999}});throw new Exception("accepted changed cost basis");}catch(InvalidOperationException){checks++;}
  try{store.RecordValuation("portfolio-account",flows[0] with{ValueUsd=999});throw new Exception("accepted replaced valuation");}catch(InvalidOperationException){checks++;}
 }
 using(var store=new AccountTransactions(path,key))Check(store.Positions("portfolio-account",[price],now).Single().TotalReturnUsd==97,"accounting survives encrypted reopen");
 foreach(var file in Directory.GetFiles(path,"*.enc"))Check(!File.ReadAllText(file).Contains("notionalUsd"),"accounting and snapshots not plaintext on disk");
 using(var store=new AccountTransactions(path,key)){
  var detailed=new AccountTransaction("fee-record","swap","pending","base","ETH","1","exchange","0x"+new string('a',64),at,at,Details:new("agent","uniswap","from-wallet","to-wallet",[new("network","estimated","0.001","ETH","base"),new("platform","reserved","0.05","USDC","base")]));
  store.Record("details-account",detailed);
  var confirmed=detailed with{Status="confirmed",UpdatedAt=at.AddMinutes(1),Details=detailed.Details! with{Fees=[new("network","charged","0.0009","ETH","base"),new("platform","charged","0.05","USDC","base","fee-hash")]}};
  store.Record("details-account",confirmed);Check(store.Read("details-account",new()).Transactions.Single().Details!.Fees[0].Amount=="0.0009","confirmed gas differs from estimate and remains distinct");
  try{store.Record("details-account",confirmed with{Details=confirmed.Details! with{Fees=[]}});throw new Exception("accepted deleted charged fees");}catch(InvalidOperationException){checks++;}
  try{store.Record("details-account",confirmed with{Details=confirmed.Details! with{Origin="manual"}});throw new Exception("accepted replaced origin");}catch(InvalidOperationException){checks++;}
  try{store.Record("details-account",confirmed with{Id="invalid-fee",Details=confirmed.Details! with{Fees=[new("unknown","charged","1","ETH","base")]}});throw new Exception("accepted unsupported fee kind");}catch(ArgumentException){checks++;}
 }
 Console.WriteLine($"Passed {checks} account transaction ledger checks.");
}finally{CryptographicOperations.ZeroMemory(key);if(Directory.Exists(path))Directory.Delete(path,true);}
