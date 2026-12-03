using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public sealed record AccountTransaction(string Id, string Type, string Status, string Network, string Asset,
    string Amount, string Direction, string Reference, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt,
    string? CounterAsset = null, string? CounterAmount = null, TransactionAccounting? Accounting = null,
    TransactionDetails? Details = null);
public sealed record TransactionFee(string Kind,string Status,string? Amount,string Asset,string Network,string? Reference=null,bool IncludedInPlatformFee=false);
public sealed record TransactionDetails(string Origin,string? Venue,string? From,string? To,TransactionFee[] Fees);
public sealed record TransactionHistoryRequest(int Page = 1, string Type = "all");
public sealed record TransactionHistory(AccountTransaction[] Transactions, int Page, bool HasMore, bool Connected, string Message);
public sealed record TransactionStorage(AccountTransactions? Store) : IDisposable { public void Dispose() => Store?.Dispose(); }

// Trusted execution/reconciliation adapters call Record after verifying account ownership
// and the provider receipt. Browser clients have read access only, never an append API.
public sealed class AccountTransactions : IDisposable
{
    readonly string root;
    readonly byte[] key;
    readonly object gate = new();
    readonly FileStream lease;
    readonly JsonSerializerOptions json = new(JsonSerializerDefaults.Web);
    sealed record Envelope(byte[] Nonce, byte[] Ciphertext, byte[] Tag);
    sealed record Inventory(string AccountId, List<AccountTransaction> Transactions, List<PortfolioValuation>? Valuations = null);
    public static readonly string[] Types = ["buy", "sell", "receive", "send", "swap", "qr-payment"];
    public AccountTransactions(string root, byte[] encryptionKey)
    {
        if(encryptionKey.Length!=32)throw new ArgumentException("A 256-bit transaction storage key is required.");
        this.root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));PrivateInventoryFiles.CreateDirectory(this.root);
        var opened=PrivateInventoryFiles.Lease(this.root);
        try{key=encryptionKey.ToArray();lease=opened;}catch{opened.Dispose();throw;}
    }
    static void Account(string account) {if(string.IsNullOrWhiteSpace(account)||account.Length>128||account.Any(char.IsControl))throw new ArgumentException("Invalid account.");}
    string PathFor(string account)=>Path.Combine(root,Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(account)))+".transactions.enc");
    static byte[] Binding(string account)=>Encoding.UTF8.GetBytes("I-MORTAL/TRANSACTIONS/V1/"+account);
    Inventory Load(string account)
    {
        Account(account);PrivateInventoryFiles.CheckDirectory(root);var path=PathFor(account);if(!Path.Exists(path))return new(account,[]);
        var envelope=JsonSerializer.Deserialize<Envelope>(PrivateInventoryFiles.Read(root,path,32_000_000),json)??throw new CryptographicException();
        var clear=new byte[envelope.Ciphertext.Length];
        try {using var aes=new AesGcm(key,16);aes.Decrypt(envelope.Nonce,envelope.Ciphertext,envelope.Tag,clear,Binding(account));var data=JsonSerializer.Deserialize<Inventory>(clear,json)??throw new CryptographicException();if(data.AccountId!=account)throw new CryptographicException();return data;}
        finally {CryptographicOperations.ZeroMemory(clear);}
    }
    void Save(Inventory data)
    {
        var clear=JsonSerializer.SerializeToUtf8Bytes(data,json);if(clear.Length>22_000_000){CryptographicOperations.ZeroMemory(clear);throw new InvalidOperationException("Encrypted transaction inventory capacity reached.");}var nonce=RandomNumberGenerator.GetBytes(12);var cipher=new byte[clear.Length];var tag=new byte[16];
        var path=PathFor(data.AccountId);
        try {
            using var aes=new AesGcm(key,16);aes.Encrypt(nonce,clear,cipher,tag,Binding(data.AccountId));
            PrivateInventoryFiles.Write(root,path,JsonSerializer.SerializeToUtf8Bytes(new Envelope(nonce,cipher,tag),json));
        } finally {CryptographicOperations.ZeroMemory(clear);}
    }
    static bool Amount(string? value)=>value is not null&&System.Text.RegularExpressions.Regex.IsMatch(value,"^(?:0|[1-9][0-9]{0,39})(?:\\.[0-9]{1,30})?$")&&value.Any(c=>c is >= '1' and <= '9');
    static bool Text(string? value,int max)=>!string.IsNullOrWhiteSpace(value)&&value.Length<=max&&!value.Any(char.IsControl);
    public void Record(string account,AccountTransaction transaction)
    {
        if(!Types.Contains(transaction.Type)||transaction.Status is not ("pending" or "confirmed" or "failed" or "cancelled")||transaction.Direction is not ("in" or "out" or "exchange")||!Text(transaction.Id,160)||!Text(transaction.Reference,256)||!Text(transaction.Network,100)||!Text(transaction.Asset,40)||!Amount(transaction.Amount)||transaction.CreatedAt>transaction.UpdatedAt||transaction.UpdatedAt>DateTimeOffset.UtcNow.AddMinutes(1)||((transaction.CounterAsset is null)!=(transaction.CounterAmount is null))||(transaction.CounterAsset is not null&&(!Text(transaction.CounterAsset,40)||!Amount(transaction.CounterAmount))))throw new ArgumentException("Invalid transaction receipt.");
        if(transaction.Accounting is { } input)transaction=transaction with{Accounting=input with{Movements=input.Movements?.ToArray()!}};
        PortfolioAccounting.Validate(transaction);
        if(transaction.Details is {} details){
            if(details.Origin is not ("agent" or "manual" or "external")||details.Venue is not null&&!Text(details.Venue,100)||details.From is not null&&!Text(details.From,256)||details.To is not null&&!Text(details.To,256)||details.Fees is not {Length:<=16})throw new ArgumentException("Invalid transaction details.");
            foreach(var fee in details.Fees)if(fee.Kind is not ("network" or "platform" or "exchange" or "builder" or "bridge")||fee.Status is not ("estimated" or "reserved" or "charged" or "refunded" or "waived" or "unavailable")||fee.Amount is not null&&fee.Amount!="0"&&!Amount(fee.Amount)||!Text(fee.Asset,100)||!Text(fee.Network,100)||fee.Reference is not null&&!Text(fee.Reference,256))throw new ArgumentException("Invalid transaction fee.");
            transaction=transaction with{Details=details with{Fees=details.Fees.ToArray()}};
        }
        lock(gate) {
            var data=Load(account);var index=data.Transactions.FindIndex(t=>t.Id==transaction.Id);
            if(transaction.Accounting is { } accounting && data.Transactions.Any(t=>t.Id!=transaction.Id && t.Accounting?.Sequence==accounting.Sequence))throw new InvalidOperationException("Accounting sequence already recorded.");
            if(index>=0) {
                var old=data.Transactions[index];
                if(old.Details is {} prior){if(transaction.Details is not {} next||prior.Origin!=next.Origin||prior.Venue!=next.Venue||prior.From!=next.From||prior.To!=next.To)throw new InvalidOperationException("Transaction provenance cannot change.");foreach(var charged in prior.Fees.Where(f=>f.Status=="charged"))if(!next.Fees.Contains(charged))throw new InvalidOperationException("Confirmed fee evidence cannot disappear.");}
                if(old.Type!=transaction.Type||old.Network!=transaction.Network||old.Reference!=transaction.Reference||old.Asset!=transaction.Asset||old.Amount!=transaction.Amount||old.Direction!=transaction.Direction||old.CreatedAt!=transaction.CreatedAt||old.CounterAsset!=transaction.CounterAsset||old.CounterAmount!=transaction.CounterAmount)throw new InvalidOperationException("Transaction identity cannot change.");
                bool sameAccounting=JsonSerializer.Serialize(old.Accounting,json)==JsonSerializer.Serialize(transaction.Accounting,json);
                if(old.Accounting is not null && !sameAccounting)throw new InvalidOperationException("Transaction accounting cannot change.");
                if(old.Accounting is null && transaction.Accounting is not null && old.Status!="pending")throw new InvalidOperationException("Final receipts require separately verified accounting migration.");
                if(transaction.UpdatedAt<old.UpdatedAt)return;
                if(old.Status!="pending"&&old.Status!=transaction.Status)throw new InvalidOperationException("Terminal transaction cannot change status.");
                if(old==transaction || sameAccounting && (old with{Accounting=null})==(transaction with{Accounting=null}))return;data.Transactions[index]=transaction;
            } else {if(data.Transactions.Count>=50000)throw new InvalidOperationException("Transaction store capacity reached.");data.Transactions.Add(transaction);}
            Save(data);
        }
    }
    public TransactionHistory Read(string account,TransactionHistoryRequest request)
    {
        if(request.Page<1||request.Page>1000||(request.Type!="all"&&!Types.Contains(request.Type)))throw new ArgumentException("Invalid transaction history filter.");
        lock(gate) {var rows=Load(account).Transactions.Where(t=>request.Type=="all"||t.Type==request.Type).OrderByDescending(t=>t.CreatedAt).ThenBy(t=>t.Id).Skip((request.Page-1)*50).Take(51).ToArray();return new(rows.Take(50).ToArray(),request.Page,rows.Length>50,true,"Recorded account transactions. Execution adapters must reconcile new receipts.");}
    }
    // Internal native reconciler only; no client-controlled balances or prices.
    public void RecordValuation(string account, PortfolioValuation valuation)
    {
        if(valuation.ValueUsd<0 || valuation.At==default || valuation.At>DateTimeOffset.UtcNow)throw new ArgumentException("Invalid verified valuation.");
        lock(gate){var data=Load(account);var rows=data.Valuations??[];var old=rows.SingleOrDefault(v=>v.At==valuation.At);
            if(old is not null){if(old!=valuation)throw new InvalidOperationException("Valuation identity cannot change.");return;}
            if(rows.Count>=50000)throw new InvalidOperationException("Valuation capacity reached.");
            rows.Add(valuation);Save(data with{Valuations=rows});}
    }
    public PortfolioPosition[] Positions(string account, PositionPrice[] prices, DateTimeOffset now)
    {lock(gate)return PortfolioAccounting.Positions(Load(account).Transactions,prices,now);}
    public AccountPerformance Performance(string account,string range,PositionPrice[] prices,DateTimeOffset now)
    {lock(gate){var data=Load(account);return PortfolioAccounting.Performance(data.Transactions,data.Valuations??[],prices,range,now);}}
    public void Dispose(){lease.Dispose();CryptographicOperations.ZeroMemory(key);}
}
