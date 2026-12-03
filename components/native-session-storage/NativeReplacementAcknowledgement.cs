using IMortal.NativeDeviceSession;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;

namespace IMortal.NativeSessionStorage;

public sealed partial class DurableNativeSessionStore
{
    // Internal native pipeline only. The reservation commits before decrypting
    // candidate bytes; no token/MAC is persisted or exposed through a UI bridge.
    internal ReplacementAcknowledgementOperation PrepareReplacementAcknowledgement()
    {
        try
        {
            long completedAt = 0;
            ReplacementAcknowledgementOperation PrepareClosedAcknowledgement()
            {
                Check(); using var connection = Connect(); using var tx = connection.BeginTransaction(deferred: false);
                using var active = Load(connection, tx); CheckTime(active);
                if (active.Stage != NativeCredentialStage.Active) throw new CryptographicException();
                using var q = connection.CreateCommand(); q.Transaction = tx;
                q.CommandText = ReplacementQuery;
                using var reader = q.ExecuteReader();
                if (!reader.Read() || reader.GetInt64(0) != active.Generation || reader.GetString(1) != "pending" ||
                    reader.GetInt64(2) is < 1 or > 32768) throw new CryptographicException();
                var ciphertext = (byte[])reader[3]; if (reader.Read()) throw new CryptographicException(); reader.Close();
                var operation = new ReplacementAcknowledgementOperation(this, active.Generation, active.Request!, active.Envelope!, active.Activation!, ciphertext);
                Execute(connection, tx, "UPDATE replacement SET stage='ack-preparing' WHERE slot=1");
                Fault?.Invoke("before-replacement-ack-reserve"); Check(); CheckTime(active);
                CommitChecked(connection, tx); Fault?.Invoke("after-replacement-ack-reserve"); Check(); CheckTime(active);
                completedAt = active.Updated;
                return operation;
            }
            var result = PrepareClosedAcknowledgement();
            CheckAfterClose(completedAt);
            return result;
        }
        catch
        {
            Interlocked.Exchange(ref poisoned, 1);
            throw new CryptographicException("Native replacement acknowledgement preparation denied or uncertain.");
        }
    }
    internal sealed class ReplacementAcknowledgementOperation : IDisposable
    {
        private readonly DurableNativeSessionStore store;
        private readonly long generation, born, started;
        private long last, lastTick;
        private readonly string request, envelope, activation;
        private readonly byte[] ciphertext;
        private int used, closed;
        internal ReplacementAcknowledgementOperation(DurableNativeSessionStore store, long generation,
            string request, string envelope, string activation, byte[] ciphertext)
        {
            this.store=store; this.generation=generation; this.request=request; this.envelope=envelope; this.activation=activation;
            this.ciphertext=ciphertext.ToArray(); born=last=store.Now(); started=lastTick=store.clock.GetTimestamp();
        }
        private void Window()
        {
            if (Volatile.Read(ref closed) != 0) throw new CryptographicException();
            var now=store.Now(); var tick=store.clock.GetTimestamp();
            if (now<last || now-born>=60 || tick<lastTick || store.clock.GetElapsedTime(started,tick)>=TimeSpan.FromSeconds(60))
                throw new CryptographicException();
            last=now; lastTick=tick; store.Check();
        }
        private void Same(SqliteConnection c, SqliteTransaction tx, string stage)
        {
            Window(); using var active=store.Load(c,tx); store.CheckTime(active);
            if (active.Stage!=NativeCredentialStage.Active || active.Generation!=generation || active.Request!=request ||
                active.Envelope!=envelope || active.Activation!=activation) throw new CryptographicException();
            using var q=c.CreateCommand();q.Transaction=tx;
            q.CommandText=ReplacementQuery;
            using var reader=q.ExecuteReader();
            if (!reader.Read() || reader.GetInt64(0)!=generation || reader.GetString(1)!=stage || reader.GetInt64(2)!=ciphertext.Length ||
                !CryptographicOperations.FixedTimeEquals((byte[])reader[3],ciphertext) || reader.Read()) throw new CryptographicException();
            Window();
        }
        internal NativeSessionDeliveryReceipt Complete(CancellationToken ct = default)
        {
            if (Interlocked.Exchange(ref used,1)!=0) throw new CryptographicException("Native replacement acknowledgement already consumed.");
            var attempted=false; var storageEntered=false; byte[]? plaintext=null;
            try
            {
                ct.ThrowIfCancellationRequested(); Window();
                storageEntered=true;
                using (var c=store.Connect()) using (var tx=c.BeginTransaction(deferred:false)) Same(c,tx,"ack-preparing");
                plaintext=store.protection.Unprotect(ciphertext);
                Window(); ct.ThrowIfCancellationRequested();
                if (plaintext.Length<33 || !CryptographicOperations.FixedTimeEquals(plaintext.AsSpan(0,32),Convert.FromHexString(activation)))
                    throw new CryptographicException();
                var encoded=plaintext.AsSpan(32).ToArray();
                NativeStoredRecord candidate;
                try { candidate=NativeStoredRecord.Decode(encoded,store.profile.Digest); }
                finally { CryptographicOperations.ZeroMemory(encoded); }
                using (candidate)
                {
                    store.CheckTime(candidate);
                    if (candidate.Generation!=generation || candidate.Stage!=NativeCredentialStage.Pending || candidate.Request==request || candidate.Envelope==envelope)
                        throw new CryptographicException();
                    var mac=HMACSHA256.HashData(candidate.Token,Encoding.ASCII.GetBytes("I-MORTAL:NATIVE-SESSION-STORED:V1\n"+candidate.Envelope));
                    try
                    {
                        using (var c=store.Connect()) using (var tx=c.BeginTransaction(deferred:false))
                        {
                            Same(c,tx,"ack-preparing"); ct.ThrowIfCancellationRequested(); attempted=true;
                            Execute(c,tx,"UPDATE replacement SET stage='ack-prepared' WHERE slot=1");
                            store.Fault?.Invoke("before-replacement-ack-commit"); Window(); ct.ThrowIfCancellationRequested();
                            CommitChecked(c, tx); store.Fault?.Invoke("after-replacement-ack-commit"); Window(); ct.ThrowIfCancellationRequested();
                        }
                        // A logout/replacement during slow hardware or fsync may
                        // not leak an ACK for a no-longer-current candidate.
                        using (var c=store.Connect()) using (var tx=c.BeginTransaction(deferred:false)) Same(c,tx,"ack-prepared");
                        store.CheckAfterClose(candidate.Updated);
                        ct.ThrowIfCancellationRequested(); Window();
                        return new(candidate.Request!,candidate.Envelope!,Convert.ToBase64String(mac));
                    }
                    finally { CryptographicOperations.ZeroMemory(mac); }
                }
            }
            catch
            {
                if (attempted || storageEntered) Interlocked.Exchange(ref store.poisoned,1);
                throw new CryptographicException("Native replacement acknowledgement denied or uncertain.");
            }
            finally { if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext); Dispose(); }
        }
        public void Dispose() { Interlocked.Exchange(ref closed,1); }
        public override string ToString()=>"NativeReplacementAcknowledgementOperation [redacted]";
    }
}
