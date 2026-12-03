using IMortal.NativeDeviceSession.Server;
using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// Synthetic protected providers and SQL transport. Not production attestation.
static class SharedChallengeChecks
{
    public static async Task<int> Run()
    {
        var checks=0;
        async Task Denied(Func<Task> action){try{await action();}catch(NativeSessionUnavailableException){checks++;return;}throw new Exception("Unsafe shared challenge accepted");}
        using var codec=new Codec();var db=new Database();var journal=new Journal();var clock=new Clock();
        var a=new PostgresNativeChallengeStore(db,codec,journal,clock);var b=new PostgresNativeChallengeStore(db,codec,journal,clock);
        NativeChallengeRecord Record()=>new(Id(),new string('a',64),new("account-fixture",DateTimeOffset.FromUnixTimeMilliseconds(clock.Now+120000)),
            new("account-fixture","device-fixture",Guid.NewGuid(),new byte[]{1,2,3},true,true,false),"agent-fixture",Id(),"session-fixture",Encoding.UTF8.GetBytes("synthetic-protected-challenge"),clock.Now+60000);
        var record=Record();await a.ReserveAsync(record,default);var saved=db.Rows[record.ChallengeId].ToArray();
        if(Encoding.UTF8.GetString(saved).Contains("account-fixture")||Encoding.UTF8.GetString(saved).Contains("synthetic-protected-challenge"))throw new Exception("SQL received plaintext");checks++;
        var results=await Task.WhenAll(Task.Run(()=>a.ConsumeAsync(record.ChallengeId,default)),Task.Run(()=>b.ConsumeAsync(record.ChallengeId,default)));
        if(results.Count(x=>x is not null)!=1||results.Single(x=>x is not null)!.Account.AccountId!="account-fixture")throw new Exception("Double consumption");checks++;
        // Simulated SQL snapshot restore must still lose to independent consumption state.
        db.Rows[record.ChallengeId]=saved;await Denied(async()=>{await b.ConsumeAsync(record.ChallengeId,default);});
        record=Record();journal.FailPublish=true;await Denied(()=>a.ReserveAsync(record,default));journal.FailPublish=false;
        await Denied(async()=>{await b.ConsumeAsync(record.ChallengeId,default);});
        record=Record();await a.ReserveAsync(record,default);db.Rows[record.ChallengeId][^1]^=1;
        await Denied(async()=>{await b.ConsumeAsync(record.ChallengeId,default);});
        record=Record();await a.ReserveAsync(record,default);await a.AbandonAsync(record.ChallengeId,default);
        if(await b.ConsumeAsync(record.ChallengeId,default) is not null)throw new Exception("Abandoned SQL row retained");checks++;
        record=Record();await a.ReserveAsync(record,default);saved=db.Rows[record.ChallengeId].ToArray();await a.AbandonAsync(record.ChallengeId,default);db.Rows[record.ChallengeId]=saved;
        await Denied(async()=>{await b.ConsumeAsync(record.ChallengeId,default);});
        record=Record();await a.ReserveAsync(record,default);clock.Now+=60000;
        await Denied(async()=>{await b.ConsumeAsync(record.ChallengeId,default);});
        clock.Now++;record=Record();journal.Available=false;var opened=db.Opened;
        await Denied(()=>a.ReserveAsync(record,default));if(db.Opened!=opened)throw new Exception("Unauthorized SQL connection");checks++;
        journal.Available=true;
        using(var cancel=new CancellationTokenSource()){cancel.Cancel();await Denied(()=>a.ReserveAsync(Record(),cancel.Token));}
        var invalid=Record() with{ExpiresAt=clock.Now};await Denied(()=>a.ReserveAsync(invalid,default));
        record=Record();db.FailAfterMutation=true;await Denied(()=>a.ReserveAsync(record,default));db.FailAfterMutation=false;
        await Denied(async()=>{await b.ConsumeAsync(record.ChallengeId,default);});
        // Two issuer instances share the store; completion need not return to worker A.
        var memory=new InMemoryNativeChallengeStore(clock);record=Record();await memory.ReserveAsync(record,default);
        record.Payload[0]^=1;var owned=await memory.ConsumeAsync(record.ChallengeId,default);
        if(owned is null||owned.Payload[0]==record.Payload[0])throw new Exception("Pilot store borrowed payload");checks++;
        using(var providers=new IssuerProviders())
        {
            const string credential="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
            NativeLoginIdentity? Login(string token)=>token==credential?new("account-fixture",DateTimeOffset.FromUnixTimeMilliseconds(clock.Now+120000)):null;
            var workerA=new NativeDeviceSessionIssuer(Login,providers,providers,"https://wallet.example",a,clock);
            var workerB=new NativeDeviceSessionIssuer(Login,providers,providers,"https://wallet.example",b,clock);
            var challenge=await workerA.ChallengeAsync(credential,"device-fixture","agent-fixture",Id());
            var payload=Convert.FromBase64String(challenge.PayloadBase64);
            using var document=JsonDocument.Parse(payload);var id=document.RootElement.GetProperty("challengeId").GetString()!;
            var proof=providers.Device.SignData(Encoding.UTF8.GetBytes(NativeDeviceSessionIssuer.RequestDomain).Concat(payload).ToArray(),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var lease=await workerB.CompleteAsync(credential,id,proof);
            if(!providers.Issuer.VerifyData(Encoding.UTF8.GetBytes(IMortal.NativeDeviceSession.DeviceSessionAuthority.Domain).Concat(Convert.FromBase64String(lease.PayloadBase64)).ToArray(),Convert.FromBase64String(lease.SignatureBase64),HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new Exception("Cross-worker completion failed");checks++;
            try{await workerA.CompleteAsync(credential,id,proof);throw new Exception("Cross-worker replay accepted");}
            catch(NativeSessionUnauthorizedException){checks++;}
        }
        return checks;
    }
    static string Id()=>Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+','-').Replace('/','_');
    sealed class Clock:TimeProvider{public long Now=1700000000000;public override DateTimeOffset GetUtcNow()=>DateTimeOffset.FromUnixTimeMilliseconds(Now);}
    sealed class IssuerProviders:IRegisteredNativeDevices,INativeSessionIssuerSigner,IDisposable
    {
        public readonly ECDsa Device=ECDsa.Create(ECCurve.NamedCurves.nistP256),Issuer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        readonly Guid registration=Guid.NewGuid();
        public bool IsAvailable=>true;public byte[] PublicKeySpki=>Issuer.ExportSubjectPublicKeyInfo();
        public Task<byte[]> SignAsync(byte[] message,CancellationToken ct)=>Task.FromResult(Issuer.SignData(message,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        public Task<RegisteredNativeDevice?> FindActiveAsync(string account,string device,string agent,CancellationToken ct)=>Task.FromResult<RegisteredNativeDevice?>(new(account,device,registration,Device.ExportSubjectPublicKeyInfo(),true,true,false));
        public void Dispose(){Device.Dispose();Issuer.Dispose();}
    }
    sealed class Codec:INativeChallengeProtection,IDisposable
    {
        readonly byte[] key=RandomNumberGenerator.GetBytes(32);
        public byte[] AccountTag(string account)=>HMACSHA256.HashData(key,Encoding.UTF8.GetBytes(account));
        public byte[] Seal(NativeChallengeRecord record){var plain=JsonSerializer.SerializeToUtf8Bytes(record);try{var output=new byte[28+plain.Length];RandomNumberGenerator.Fill(output.AsSpan(0,12));using var aes=new AesGcm(key,16);aes.Encrypt(output.AsSpan(0,12),plain,output.AsSpan(28),output.AsSpan(12,16),Encoding.ASCII.GetBytes(record.ChallengeId));return output;}finally{CryptographicOperations.ZeroMemory(plain);}}
        public NativeChallengeRecord Open(string id,byte[] ciphertext){var plain=new byte[ciphertext.Length-28];try{using var aes=new AesGcm(key,16);aes.Decrypt(ciphertext.AsSpan(0,12),ciphertext.AsSpan(28),ciphertext.AsSpan(12,16),plain,Encoding.ASCII.GetBytes(id));return JsonSerializer.Deserialize<NativeChallengeRecord>(plain)!;}finally{CryptographicOperations.ZeroMemory(plain);}}
        public void Dispose()=>CryptographicOperations.ZeroMemory(key);
    }
    sealed class Journal:INativeChallengeJournal
    {
        readonly Dictionary<string,(string Hash,int State)> rows=new();readonly object gate=new();public bool Available=true,FailPublish;
        public Task CheckAsync(CancellationToken ct){ct.ThrowIfCancellationRequested();if(!Available)throw new Exception();return Task.CompletedTask;}
        public Task BeginAsync(string id,string hash,long expires,CancellationToken ct){ct.ThrowIfCancellationRequested();lock(gate)rows.Add(id,(hash,0));return Task.CompletedTask;}
        public Task PublishAsync(string id,string hash,CancellationToken ct){lock(gate){if(FailPublish||rows[id]!=(hash,0))throw new Exception();rows[id]=(hash,1);}return Task.CompletedTask;}
        public Task ConsumeAsync(string id,string hash,CancellationToken ct){lock(gate){if(rows[id]!=(hash,1))throw new Exception();rows[id]=(hash,2);}return Task.CompletedTask;}
        public Task AbandonAsync(string id,CancellationToken ct){lock(gate){if(rows.TryGetValue(id,out var r))rows[id]=(r.Hash,2);}return Task.CompletedTask;}
    }
    sealed class Database:INativeChallengeSqlConnector
    {
        public readonly Dictionary<string,byte[]> Rows=new();readonly object gate=new();public int Opened;public bool FailAfterMutation;
        public Task<DbConnection> OpenVerifiedAsync(CancellationToken ct){Interlocked.Increment(ref Opened);return Task.FromResult<DbConnection>(new Connection(this));}
        public object? Execute(Command cmd){lock(gate){var id=(string)cmd.Parameters["id"].Value!;if(cmd.CommandText.Contains(".reserve(")){if(!Rows.TryAdd(id,((byte[])cmd.Parameters["record"].Value!).ToArray()))return false;if(FailAfterMutation)throw new Exception("synthetic uncertain write");return true;}if(cmd.CommandText.Contains(".consume("))return Rows.Remove(id,out var row)?row:null;return Rows.Remove(id);}}
    }
    sealed class Connection(Database db):DbConnection
    {
        [AllowNull] public override string ConnectionString{get;set;}="";public override string Database=>"synthetic";public override string DataSource=>"synthetic";public override string ServerVersion=>"synthetic";public override ConnectionState State=>ConnectionState.Open;
        public override void ChangeDatabase(string name)=>throw new NotSupportedException();public override void Close(){}public override void Open(){}protected override DbTransaction BeginDbTransaction(IsolationLevel level)=>throw new NotSupportedException();protected override DbCommand CreateDbCommand()=>new Command(db);
    }
    sealed class Command(Database db):DbCommand
    {
        readonly Parameters parameters=new();[AllowNull]public override string CommandText{get;set;}="";public override int CommandTimeout{get;set;}public override CommandType CommandType{get;set;}=CommandType.Text;public override bool DesignTimeVisible{get;set;}public override UpdateRowSource UpdatedRowSource{get;set;}
        protected override DbConnection? DbConnection{get;set;}protected override DbTransaction? DbTransaction{get;set;}protected override DbParameterCollection DbParameterCollection=>parameters;public override void Cancel(){}public override int ExecuteNonQuery()=>throw new NotSupportedException();public override object? ExecuteScalar()=>db.Execute(this);public override void Prepare(){}protected override DbParameter CreateDbParameter()=>new Parameter();protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)=>throw new NotSupportedException();
    }
    sealed class Parameter:DbParameter
    {
        public override DbType DbType{get;set;}public override ParameterDirection Direction{get;set;}=ParameterDirection.Input;public override bool IsNullable{get;set;}[AllowNull]public override string ParameterName{get;set;}="";[AllowNull]public override string SourceColumn{get;set;}="";public override object? Value{get;set;}public override bool SourceColumnNullMapping{get;set;}public override int Size{get;set;}public override void ResetDbType(){}
    }
    sealed class Parameters:DbParameterCollection
    {
        readonly List<DbParameter> items=new();public override int Count=>items.Count;public override object SyncRoot=>this;
        public override int Add(object value){items.Add((DbParameter)value);return items.Count-1;}public override void AddRange(Array values){foreach(var x in values)Add(x!);}public override void Clear()=>items.Clear();public override bool Contains(object value)=>items.Contains((DbParameter)value);public override bool Contains(string value)=>IndexOf(value)>=0;public override void CopyTo(Array array,int index)=>((ICollection)items).CopyTo(array,index);public override IEnumerator GetEnumerator()=>items.GetEnumerator();public override int IndexOf(object value)=>items.IndexOf((DbParameter)value);public override int IndexOf(string name)=>items.FindIndex(p=>p.ParameterName==name);public override void Insert(int index,object value)=>items.Insert(index,(DbParameter)value);public override void Remove(object value)=>items.Remove((DbParameter)value);public override void RemoveAt(int index)=>items.RemoveAt(index);public override void RemoveAt(string name)=>RemoveAt(IndexOf(name));protected override DbParameter GetParameter(int index)=>items[index];protected override DbParameter GetParameter(string name)=>items[IndexOf(name)];protected override void SetParameter(int index,DbParameter value)=>items[index]=value;protected override void SetParameter(string name,DbParameter value)=>SetParameter(IndexOf(name),value);
    }
}
