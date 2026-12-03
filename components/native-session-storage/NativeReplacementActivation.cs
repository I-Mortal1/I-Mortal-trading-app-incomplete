using IMortal.NativeDeviceSession;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;

namespace IMortal.NativeSessionStorage;

public sealed partial class DurableNativeSessionStore
{
    // Internal only. ack-preparing is reused as a burned one-use reservation;
    // restart cannot replay activation or ACK. No schema/reset fallback exists.
    internal ReplacementActivationOperation PrepareReplacementActivation(IReadOnlyDictionary<string,string> subject,
        string sessionCommitDigest, long sessionRevision) =>
        PrepareReplacementActivationAttempt(subject,sessionCommitDigest,sessionRevision,recovery:false);

    // Explicit fresh-nonce recovery, not a retry/reset of the burned operation.
    // No ACK/token leaves this object. Only a newly signed current-server receipt
    // can promote, and the existing exact-generation CAS still selects one winner.
    internal ReplacementActivationOperation PrepareReplacementActivationRecovery(IReadOnlyDictionary<string,string> subject,
        string sessionCommitDigest, long sessionRevision) =>
        PrepareReplacementActivationAttempt(subject,sessionCommitDigest,sessionRevision,recovery:true);

    private ReplacementActivationOperation PrepareReplacementActivationAttempt(IReadOnlyDictionary<string,string> subject,
        string sessionCommitDigest, long sessionRevision, bool recovery)
    {
        var attempted=false; var storageEntered=false;
        ReplacementActivationOperation? prepared = null;
        try
        {
            long completedAt = 0;
            ReplacementActivationOperation PrepareClosedActivation()
            {
                Check(); if (!NativeStorageProfile.Hex(sessionCommitDigest) || sessionRevision<2) throw new CryptographicException();
                storageEntered=true;
                using var c=Connect(); using var tx=c.BeginTransaction(deferred:false);
                using var active=Load(c,tx); CheckTime(active);
                if (active.Stage!=NativeCredentialStage.Active) throw new CryptographicException();
                using var query=c.CreateCommand(); query.Transaction=tx;
                query.CommandText=ReplacementQuery;
                byte[] ciphertext;
                using(var reader=query.ExecuteReader())
                {
                    if (!reader.Read() || reader.GetInt64(0)!=active.Generation || reader.GetString(1)!=(recovery?"ack-preparing":"ack-prepared") ||
                        reader.GetInt64(2) is <1 or >32768) throw new CryptographicException();
                    ciphertext=(byte[])reader[3]; if(reader.Read())throw new CryptographicException();
                }
                if(!recovery)
                {
                    attempted=true; Execute(c,tx,"UPDATE replacement SET stage='ack-preparing' WHERE slot=1");
                    Fault?.Invoke("before-replacement-activation-reserve");
                }
                Check(); CheckTime(active);CommitChecked(c, tx);
                if(!recovery)Fault?.Invoke("after-replacement-activation-reserve");
                Check(); CheckTime(active);
                completedAt = active.Updated;
                prepared = new(this,active.Generation,active.Request!,active.Envelope!,active.Activation!,ciphertext,
                    subject,sessionCommitDigest,sessionRevision);
                return prepared;
            }
            var result = PrepareClosedActivation();
            CheckAfterClose(completedAt);
            return result;
        }
        catch
        {
            if(attempted || storageEntered)Interlocked.Exchange(ref poisoned,1);
            prepared?.Dispose();
            throw new CryptographicException("Native replacement activation preparation denied or uncertain.");
        }
    }
    internal sealed class ReplacementActivationOperation : IProtectedSessionActivationStore, IDisposable
    {
        private readonly DurableNativeSessionStore store;
        private readonly long generation,born,started;
        private long last,lastTick;
        private readonly string request,envelope,activation;
        private readonly byte[] ciphertext;
        private readonly NativeStoredRecord candidate;
        private readonly NativeSessionActivation verifier;
        private int used,closed;
        internal ReplacementActivationOperation(DurableNativeSessionStore store,long generation,string request,string envelope,
            string activation,byte[] ciphertext,IReadOnlyDictionary<string,string> subject,string commit,long revision)
        {
            this.store=store;this.generation=generation;this.request=request;this.envelope=envelope;this.activation=activation;
            this.ciphertext=ciphertext.ToArray();born=last=store.Now();started=lastTick=store.clock.GetTimestamp();
            NativeStoredRecord? decoded=null;
            try
            {
                using(var c=store.Connect())using(var tx=c.BeginTransaction(deferred:false))using(var active=Same(c,tx)){}
                var plain=store.protection.Unprotect(this.ciphertext);
                try
                {
                    if(plain.Length<33 || !CryptographicOperations.FixedTimeEquals(plain.AsSpan(0,32),Convert.FromHexString(activation)))throw new CryptographicException();
                    var bytes=plain.AsSpan(32).ToArray();
                    try{decoded=NativeStoredRecord.Decode(bytes,store.profile.Digest);}finally{CryptographicOperations.ZeroMemory(bytes);}
                }
                finally{CryptographicOperations.ZeroMemory(plain);}
                store.CheckTime(decoded);
                if(decoded.Generation!=generation || decoded.Stage!=NativeCredentialStage.Pending || decoded.Request==request || decoded.Envelope==envelope)throw new CryptographicException();
                using(var c=store.Connect())using(var tx=c.BeginTransaction(deferred:false))using(var active=Same(c,tx)){}
                store.CheckAfterClose(decoded.Updated);
                candidate=decoded;
                verifier=store.profile.ReplacementActivation(subject,new(candidate.Request!,candidate.Envelope!,""),commit,revision,store.clock);
                Window();
            }
            catch{Interlocked.Exchange(ref store.poisoned,1);verifier?.Dispose();decoded?.Dispose();throw;}
        }
        private void Window()
        {
            if(Volatile.Read(ref closed)!=0)throw new CryptographicException();
            var now=store.Now();var tick=store.clock.GetTimestamp();
            if(now<last || now-born>=60 || tick<lastTick || store.clock.GetElapsedTime(started,tick)>=TimeSpan.FromSeconds(60))throw new CryptographicException();
            last=now;lastTick=tick;store.Check();
        }
        private NativeStoredRecord Same(SqliteConnection c,SqliteTransaction tx)
        {
            Window();var active=store.Load(c,tx);
            try
            {
                store.CheckTime(active);
                if(active.Stage!=NativeCredentialStage.Active || active.Generation!=generation || active.Request!=request || active.Envelope!=envelope || active.Activation!=activation)throw new CryptographicException();
                using var q=c.CreateCommand();q.Transaction=tx;
                q.CommandText=ReplacementQuery;
                using var reader=q.ExecuteReader();
                if(!reader.Read() || reader.GetInt64(0)!=generation || reader.GetString(1)!="ack-preparing" || reader.GetInt64(2)!=ciphertext.Length ||
                    !CryptographicOperations.FixedTimeEquals((byte[])reader[3],ciphertext) || reader.Read())throw new CryptographicException();
                Window();return active;
            }
            catch{active.Dispose();throw;}
        }
        internal byte[] GetRequestBytes()
        {
            var storageEntered=false;
            try
            {
                if(Volatile.Read(ref used)!=0)throw new CryptographicException();
                storageEntered=true;
                long completedAt;
                using(var c=store.Connect())using(var tx=c.BeginTransaction(deferred:false))using(var active=Same(c,tx)) { completedAt=active.Updated; }
                store.CheckAfterClose(completedAt);
                var bytes=verifier.GetRequestBytes();Window();return bytes;
            }
            catch{if(storageEntered)Interlocked.Exchange(ref store.poisoned,1);Dispose();throw new CryptographicException("Native replacement request unavailable.");}
        }
        internal async Task<VerifiedSessionActivation> CompleteAsync(ReadOnlyMemory<byte> payload,ReadOnlyMemory<byte> signature,CancellationToken ct=default)
        {
            if(Interlocked.Exchange(ref used,1)!=0)throw new CryptographicException("Native replacement activation consumed.");
            try{Window();return await verifier.AcceptAsync(payload,signature,this,ct);}
            catch{Interlocked.Exchange(ref store.poisoned,1);throw new CryptographicException("Native replacement activation denied or uncertain.");}
            finally{Dispose();}
        }
        Task<bool> IProtectedSessionActivationStore.PromoteIfPendingAsync(string nextRequest,string nextEnvelope,string digest,
            ReadOnlyMemory<byte> payload,ReadOnlyMemory<byte> signature,CancellationToken ct)
        {
            var attempted=false; var storageEntered=false;
            try
            {
                long completedAt = 0;
                Task<bool> ExecuteClosedPromotion()
                {
                    Window();ct.ThrowIfCancellationRequested();
                    if(nextRequest!=candidate.Request || nextEnvelope!=candidate.Envelope)throw new CryptographicException();
                    storageEntered=true;
                    using var c=store.Connect();using var tx=c.BeginTransaction(deferred:false);using var active=Same(c,tx);
                    candidate.Stage=NativeCredentialStage.Active;candidate.Activation=digest;candidate.Payload=payload.ToArray();candidate.Signature=signature.ToArray();
                    candidate.Generation=checked(generation+1);candidate.Updated=store.Now();store.CheckTime(candidate);
                    NativeSessionReplacementEvidence.Verify(store.profile,active,candidate,store.Now());
                    var encrypted=store.Encrypt(candidate);
                    Window();ct.ThrowIfCancellationRequested();NativeSessionReplacementEvidence.Verify(store.profile,active,candidate,store.Now());
                    using var update=c.CreateCommand();update.Transaction=tx;
                    update.CommandText="UPDATE credential SET generation=$new,encrypted=$data WHERE slot=1 AND generation=$old";
                    update.Parameters.AddWithValue("$new",candidate.Generation);update.Parameters.AddWithValue("$data",encrypted);update.Parameters.AddWithValue("$old",generation);
                    attempted=true;if(update.ExecuteNonQuery()!=1)throw new CryptographicException();
                    Execute(c,tx,"DELETE FROM replacement WHERE slot=1");store.Fault?.Invoke("before-replacement-activation-commit");
                    Window();ct.ThrowIfCancellationRequested();store.profile.Verify(candidate,store.Now(),true);
                    CommitChecked(c, tx);store.Fault?.Invoke("after-replacement-activation-commit");
                    Window();ct.ThrowIfCancellationRequested();store.profile.Verify(candidate,store.Now(),true);
                    completedAt = candidate.Updated;
                    return Task.FromResult(true);
                }
                var result = ExecuteClosedPromotion();
                store.CheckAfterClose(completedAt);
                Window();ct.ThrowIfCancellationRequested();store.profile.Verify(candidate,store.Now(),true);
                return result;
            }
            catch{if(attempted || storageEntered)Interlocked.Exchange(ref store.poisoned,1);return Task.FromException<bool>(new CryptographicException("Native replacement write denied or uncertain."));}
        }
        Task<bool> IProtectedSessionActivationStore.ClearIfActivationCurrentAsync(string r,string a,CancellationToken ct) => store.ClearIfActivationCurrentAsync(r,a,ct);
        Task<bool> IProtectedInitialSessionStore.StagePendingAsync(string r,string e,ReadOnlyMemory<byte> t,CancellationToken ct) => Task.FromException<bool>(new CryptographicException());
        Task<bool> IProtectedInitialSessionStore.ClearIfCurrentAsync(string r,CancellationToken ct) => Task.FromResult(false);
        public void Dispose(){if(Interlocked.Exchange(ref closed,1)==0){verifier?.Dispose();candidate?.Dispose();}}
        public override string ToString()=>"NativeReplacementActivationOperation [redacted]";
    }
}
