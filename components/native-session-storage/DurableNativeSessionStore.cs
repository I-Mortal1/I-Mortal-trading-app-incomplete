using IMortal.NativeDeviceSession;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;

namespace IMortal.NativeSessionStorage;

/// <summary>Encrypted desktop session state. Does not expose credential bytes or
/// authorize an account. NativeSessionActivation plus current server validation
/// remain mandatory. No migration, overwrite, key creation or fallback on open.</summary>
public sealed partial class DurableNativeSessionStore : IProtectedSessionActivationStore
{
    private const int ApplicationId = 0x494d4e53;
    private const string Schema = "CREATE TABLE credential (slot INTEGER PRIMARY KEY CHECK(slot=1), generation INTEGER NOT NULL CHECK(generation>0), encrypted BLOB NOT NULL CHECK(length(encrypted) BETWEEN 1 AND 32768)) STRICT";
    private const string ReplacementSchema = "CREATE TABLE replacement (slot INTEGER PRIMARY KEY CHECK(slot=1), base_generation INTEGER NOT NULL CHECK(base_generation>0), stage TEXT NOT NULL CHECK(stage IN ('pending','ack-preparing','ack-prepared')), encrypted BLOB NOT NULL CHECK(length(encrypted) BETWEEN 1 AND 32768)) STRICT";
    // Fixed provider-side projections: invalid values become rejecting sentinels
    // before managed blob/string allocation or any record unprotection.
    private const string CredentialQuery = "SELECT CASE WHEN typeof(generation)='integer' AND generation>=1 THEN generation ELSE 0 END,CASE WHEN typeof(encrypted)='blob' AND length(encrypted) BETWEEN 1 AND 32768 THEN length(encrypted) ELSE 0 END,CASE WHEN typeof(encrypted)='blob' AND length(encrypted) BETWEEN 1 AND 32768 THEN encrypted ELSE X'' END FROM credential WHERE slot=1 LIMIT 2";
    private const string ReplacementQuery = "SELECT CASE WHEN typeof(base_generation)='integer' AND base_generation>=1 THEN base_generation ELSE 0 END,CASE WHEN typeof(stage)='text' AND stage IN ('pending','ack-preparing','ack-prepared') THEN stage ELSE '' END,CASE WHEN typeof(encrypted)='blob' AND length(encrypted) BETWEEN 1 AND 32768 THEN length(encrypted) ELSE 0 END,CASE WHEN typeof(encrypted)='blob' AND length(encrypted) BETWEEN 1 AND 32768 THEN encrypted ELSE X'' END FROM replacement WHERE slot=1 LIMIT 2";
    private readonly string path;
    private readonly NativeRecordProtection protection;
    private readonly NativeStorageProfile profile;
    private readonly TimeProvider clock;
    private int poisoned;
    internal Action<string>? Fault;
    private DurableNativeSessionStore(string directory, NativeRecordProtection protection, NativeStorageProfile profile, TimeProvider? clock)
    {
        this.path = Path.Combine(PrivateNativeStoragePath.ValidateDirectory(directory), "session-state.sqlite3");
        this.protection = protection ?? throw new ArgumentNullException(nameof(protection));
        this.profile = profile ?? throw new ArgumentNullException(nameof(profile)); this.clock = clock ?? TimeProvider.System;
    }
    public static DurableNativeSessionStore CreateForAuthorizedEnrollment(string privateDirectory, NativeRecordProtection protection,
        NativeStorageProfile profile, TimeProvider? clock = null)
    {
        var store = new DurableNativeSessionStore(privateDirectory, protection, profile, clock);
        try
        {
            store.Check();
            PrivateNativeStoragePath.RequireNoEnrollmentSidecars(store.path);
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, Options = FileOptions.WriteThrough };
            if (OperatingSystem.IsLinux()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            store.Check(); // Revalidate after metadata work, at file creation.
            using (var file = new FileStream(store.path, options)) file.Flush(true);
            // If any subsequent step fails, leave the reservation. Do not reset/retry.
            long completedAt;
            using (var connection = store.Connect(false))
            using (var transaction = connection.BeginTransaction(deferred: false))
            {
                Execute(connection, transaction, Schema);
                Execute(connection, transaction, ReplacementSchema);
                Execute(connection, transaction, $"PRAGMA application_id={ApplicationId}; PRAGMA user_version=3");
                using var record = new NativeStoredRecord { Generation = 1, Created = store.Now(), Updated = store.Now(), Stage = NativeCredentialStage.Empty };
                store.CheckTime(record);
                var encrypted = store.Encrypt(record);
                using var insert = connection.CreateCommand(); insert.Transaction = transaction;
                insert.CommandText = "INSERT INTO credential(slot,generation,encrypted) VALUES(1,1,$data)";
                insert.Parameters.AddWithValue("$data", encrypted); insert.ExecuteNonQuery();
                store.Check(); store.CheckTime(record); CommitChecked(connection, transaction); store.Check(); store.CheckTime(record);
                completedAt = record.Updated;
            }
            store.CheckAfterClose(completedAt);
            return store;
        }
        catch { Interlocked.Exchange(ref store.poisoned, 1); throw new CryptographicException("Native store creation failed or uncertain; do not reset or retry."); }
    }
    public static DurableNativeSessionStore OpenExisting(string privateDirectory, NativeRecordProtection protection,
        NativeStorageProfile profile, TimeProvider? clock = null)
    {
        var store = new DurableNativeSessionStore(privateDirectory, protection, profile, clock);
        _ = store.Inspect(); return store;
    }
    internal void RequireMatchingProfile(NativeStorageProfile expected)
    {
        Check(); expected.Check();
        if (!CryptographicOperations.FixedTimeEquals(profile.Digest, expected.Digest))
            throw new CryptographicException("Native storage enrollment mismatch.");
        Check();
    }
    public override string ToString() => "DurableNativeSessionStore [redacted]";
    public NativeCredentialStatus Inspect()
    {
        try
        {
            Check(); NativeCredentialStatus status; long completedAt;
            using (var connection = Connect())
            using (var transaction = connection.BeginTransaction(deferred: false))
            using (var record = Load(connection, transaction))
            {
                CheckTime(record); Check();
                status = new(record.Stage, record.Generation); completedAt = record.Updated;
            }
            CheckAfterClose(completedAt);
            return status;
        }
        catch { Interlocked.Exchange(ref poisoned, 1); throw new CryptographicException("Native store unavailable."); }
    }
    public Task<bool> StagePendingAsync(string requestDigest, string envelopeDigest, ReadOnlyMemory<byte> token, CancellationToken ct)
    {
        if (!NativeStorageProfile.Hex(requestDigest) || !NativeStorageProfile.Hex(envelopeDigest) || token.Length != 32)
            return Task.FromException<bool>(new CryptographicException("Invalid pending record."));
        return Run(ct, record =>
        {
            if (record.Stage != NativeCredentialStage.Empty || record.Request == requestDigest) return false;
            record.Stage = NativeCredentialStage.Pending; record.Request = requestDigest; record.Envelope = envelopeDigest;
            record.Created = Now(); record.Token = token.ToArray(); return true;
        });
    }
    public Task<bool> ClearIfCurrentAsync(string requestDigest, CancellationToken ct) => Run(ct, record =>
    {
        if (record.Stage != NativeCredentialStage.Pending || record.Request != requestDigest) return false;
        Empty(record); return true;
    });
    public Task<bool> PromoteIfPendingAsync(string requestDigest, string envelopeDigest, string activationDigest,
        ReadOnlyMemory<byte> payload, ReadOnlyMemory<byte> signature, CancellationToken ct)
    {
        if (!NativeStorageProfile.Hex(activationDigest) || payload.Length is < 1 or > 4096 || signature.Length != 64)
            return Task.FromException<bool>(new CryptographicException("Invalid activation record."));
        // Freeze public activation evidence before waiting for the storage lock.
        var exactPayload = payload.ToArray();
        var exactSignature = signature.ToArray();
        return Run(ct, record =>
        {
            if (record.Stage != NativeCredentialStage.Pending || record.Request != requestDigest || record.Envelope != envelopeDigest) return false;
            record.Activation = activationDigest; record.Payload = exactPayload; record.Signature = exactSignature;
            profile.Verify(record, Now(), true); record.Stage = NativeCredentialStage.Active; return true;
        }, promotion: true);
    }
    public Task<bool> ClearIfActivationCurrentAsync(string requestDigest, string activationDigest, CancellationToken ct) => Run(ct, record =>
    {
        if (record.Stage != NativeCredentialStage.Active || record.Request != requestDigest || record.Activation != activationDigest) return false;
        Empty(record); return true;
    });
    /// <summary>Captures local session identity only. Server revocation and
    /// in-flight handshake cancellation are separate host responsibilities.</summary>
    public LocalLogoutOperation PrepareLocalLogout() => PrepareLocalLogoutForRequest(null);
    internal LocalLogoutOperation PrepareLocalLogoutForRequest(string? expectedRequest)
    {
        try
        {
            long completedAt = 0;
            LocalLogoutOperation ReadClosedLogout()
            {
                Check(); using var connection = Connect(); using var transaction = connection.BeginTransaction(deferred: false);
                using var record = Load(connection, transaction); CheckTime(record); Check();
                // A disposed/old handshake must never select an unrelated login.
                var selected = expectedRequest is null || record.Request == expectedRequest;
                completedAt = record.Updated;
                return new LocalLogoutOperation(this, record.Generation,
                    selected ? record.Stage : NativeCredentialStage.Empty, record.Request, record.Envelope, record.Activation);
            }
            var result = ReadClosedLogout();
            CheckAfterClose(completedAt);
            return result;
        }
        catch { Interlocked.Exchange(ref poisoned, 1); throw new CryptographicException("Native logout preparation unavailable."); }
    }
    public sealed class LocalLogoutOperation : IDisposable
    {
        private readonly DurableNativeSessionStore store;
        private readonly long generation;
        private readonly NativeCredentialStage stage;
        private readonly string? request, envelope, activation;
        private int used;
        internal LocalLogoutOperation(DurableNativeSessionStore store, long generation, NativeCredentialStage stage,
            string? request, string? envelope, string? activation)
        { this.store=store; this.generation=generation; this.stage=stage; this.request=request; this.envelope=envelope; this.activation=activation; }
        public Task<bool> CompleteAsync(CancellationToken ct = default)
        {
            if (Interlocked.Exchange(ref used, 1) != 0)
                return Task.FromException<bool>(new CryptographicException("Native logout already consumed."));
            return store.Run(ct, record =>
            {
                if (stage == NativeCredentialStage.Empty || record.Generation != generation || record.Stage != stage ||
                    record.Request != request || record.Envelope != envelope || record.Activation != activation) return false;
                Empty(record); return true;
            });
        }
        public void Dispose() => Interlocked.Exchange(ref used, 1);
        public override string ToString() => "NativeLocalLogoutOperation [redacted]";
    }
    /// <summary>Captures a verified active slot. Candidate staging never changes
    /// that slot and provides no renewal activation or account authority.</summary>
    internal ReplacementStagingOperation PrepareReplacementStaging()
    {
        try
        {
            long completedAt = 0;
            ReplacementStagingOperation ReadClosedReplacement()
            {
                Check(); using var connection = Connect(); using var transaction = connection.BeginTransaction(deferred: false);
                using var record = Load(connection, transaction); CheckTime(record); Check();
                if (record.Stage != NativeCredentialStage.Active) throw new CryptographicException();
                completedAt = record.Updated;
                return new(this, record.Generation, record.Request!, record.Envelope!, record.Activation!);
            }
            var result = ReadClosedReplacement();
            CheckAfterClose(completedAt);
            return result;
        }
        catch { Interlocked.Exchange(ref poisoned, 1); throw new CryptographicException("Native replacement preparation unavailable."); }
    }
    internal sealed class ReplacementStagingOperation : IDisposable
    {
        private readonly DurableNativeSessionStore store;
        private readonly long generation;
        private readonly string request, envelope, activation;
        private int used, closed;
        private void CheckOpen()
        {
            if (Volatile.Read(ref closed) != 0) throw new CryptographicException();
        }
        internal ReplacementStagingOperation(DurableNativeSessionStore store, long generation,
            string request, string envelope, string activation)
        { this.store=store; this.generation=generation; this.request=request; this.envelope=envelope; this.activation=activation; }
        internal Task StageAsync(string nextRequest, string nextEnvelope, ReadOnlyMemory<byte> token, CancellationToken ct = default)
        {
            if (Interlocked.Exchange(ref used, 1) != 0)
                return Task.FromException(new CryptographicException("Native replacement staging already consumed."));
            var attempted = false; var storageEntered = false;
            try
            {
                long completedAt = 0;
                Task ExecuteClosedStaging()
                {
                    CheckOpen(); ct.ThrowIfCancellationRequested(); store.Check();
                    if (!NativeStorageProfile.Hex(nextRequest) || !NativeStorageProfile.Hex(nextEnvelope) || token.Length != 32 ||
                        nextRequest == request || nextEnvelope == envelope) throw new CryptographicException();
                    storageEntered = true;
                    using var connection = store.Connect(); using var transaction = connection.BeginTransaction(deferred: false);
                    using var active = store.Load(connection, transaction); store.CheckTime(active);
                    if (active.Stage != NativeCredentialStage.Active || active.Generation != generation ||
                        active.Request != request || active.Envelope != envelope || active.Activation != activation) throw new CryptographicException();
                    using var candidate = new NativeStoredRecord { Generation = generation, Created = store.Now(), Updated = store.Now(),
                        Stage = NativeCredentialStage.Pending, Request = nextRequest, Envelope = nextEnvelope, Token = token.ToArray() };
                    var encoded = candidate.Encode(store.profile.Digest);
                    var bound = new byte[32 + encoded.Length];
                    byte[] encrypted;
                    try
                    {
                        Convert.FromHexString(activation).CopyTo(bound, 0); encoded.CopyTo(bound, 32);
                        encrypted = store.protection.Protect(bound);
                        if (encrypted.Length is < 1 or > 32768) throw new CryptographicException();
                    }
                    finally { CryptographicOperations.ZeroMemory(encoded); CryptographicOperations.ZeroMemory(bound); }
                    using var insert = connection.CreateCommand(); insert.Transaction = transaction;
                    insert.CommandText = "INSERT INTO replacement(slot,base_generation,stage,encrypted) VALUES(1,$base,'pending',$data) ON CONFLICT(slot) DO UPDATE SET base_generation=$base,stage='pending',encrypted=$data WHERE replacement.base_generation < $base";
                    insert.Parameters.AddWithValue("$base", generation); insert.Parameters.AddWithValue("$data", encrypted);
                    CheckOpen(); ct.ThrowIfCancellationRequested(); store.Check(); store.CheckTime(active); store.CheckTime(candidate);
                    attempted = true;
                    if (insert.ExecuteNonQuery() != 1) throw new CryptographicException();
                    store.Fault?.Invoke("before-replacement-commit");
                    CheckOpen(); ct.ThrowIfCancellationRequested(); store.Check(); store.CheckTime(active); store.CheckTime(candidate);
                    CommitChecked(connection, transaction); store.Fault?.Invoke("after-replacement-commit");
                    CheckOpen(); ct.ThrowIfCancellationRequested(); store.Check(); store.CheckTime(active); store.CheckTime(candidate);
                    completedAt = Math.Max(active.Updated, candidate.Updated);
                    return Task.CompletedTask;
                }
                var result = ExecuteClosedStaging();
                store.CheckAfterClose(completedAt);
                CheckOpen(); ct.ThrowIfCancellationRequested();
                return result;
            }
            catch
            {
                if (attempted || storageEntered) Interlocked.Exchange(ref store.poisoned, 1);
                return Task.FromException(new CryptographicException("Native replacement staging denied or uncertain."));
            }
            finally { Dispose(); }
        }
        public void Dispose() { Interlocked.Exchange(ref closed, 1); Interlocked.Exchange(ref used, 1); }
        public override string ToString() => "NativeReplacementStagingOperation [redacted]";
    }
    private static void Empty(NativeStoredRecord record)
    {
        record.Dispose(); record.Token = []; record.Payload = []; record.Signature = [];
        record.Envelope = null; record.Activation = null; record.Stage = NativeCredentialStage.Empty;
        // Last request retained as a tombstone; local state does not replace the
        // server's permanent replay/revocation ledger or protect whole-file rollback.
    }
    private Task<bool> Run(CancellationToken ct, Func<NativeStoredRecord, bool> change, bool promotion = false)
    {
        var writeAttempted = false; var storageEntered = false;
        try
        {
            long completedAt = 0;
            Task<bool> ExecuteClosedTransition()
            {
                ct.ThrowIfCancellationRequested(); Check();
                storageEntered = true;
                using var connection = Connect(); using var transaction = connection.BeginTransaction(deferred: false);
                using var record = Load(connection, transaction); CheckTime(record);
                if (!change(record)) { completedAt = record.Updated; return Task.FromResult(false); }
                var old = record.Generation; var previousTime = record.Updated;
                record.Generation = checked(old + 1); record.Updated = Now();
                if (record.Updated < previousTime || record.Updated < record.Created) throw new CryptographicException();
                var encrypted = Encrypt(record);
                ct.ThrowIfCancellationRequested(); Check(); CheckTime(record);
                if (promotion) profile.Verify(record, Now(), true);
                using var update = connection.CreateCommand(); update.Transaction = transaction;
                update.CommandText = "UPDATE credential SET generation=$new,encrypted=$data WHERE slot=1 AND generation=$old";
                update.Parameters.AddWithValue("$new", record.Generation); update.Parameters.AddWithValue("$old", old); update.Parameters.AddWithValue("$data", encrypted);
                writeAttempted = true;
                if (record.Stage == NativeCredentialStage.Empty) Execute(connection, transaction, "DELETE FROM replacement");
                if (update.ExecuteNonQuery() != 1) throw new CryptographicException();
                Fault?.Invoke("before-commit");
                ct.ThrowIfCancellationRequested(); Check(); CheckTime(record);
                if (promotion) profile.Verify(record, Now(), true);
                CommitChecked(connection, transaction); Fault?.Invoke("after-commit");
                ct.ThrowIfCancellationRequested(); Check(); CheckTime(record);
                if (promotion) profile.Verify(record, Now(), true);
                completedAt = record.Updated;
                return Task.FromResult(true);
            }
            var result = ExecuteClosedTransition();
            CheckAfterClose(completedAt);
            ct.ThrowIfCancellationRequested();
            return result;
        }
        catch
        {
            if (writeAttempted || storageEntered) Interlocked.Exchange(ref poisoned, 1);
            return Task.FromException<bool>(new CryptographicException(writeAttempted ?
                "Native write denied or uncertain; no retry permitted." : "Native store operation denied."));
        }
    }
    private byte[] Encrypt(NativeStoredRecord record)
    {
        var plaintext = record.Encode(profile.Digest);
        try { var encrypted = protection.Protect(plaintext); if (encrypted.Length is < 1 or > 32768) throw new CryptographicException(); return encrypted; }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
    private NativeStoredRecord Load(SqliteConnection connection, SqliteTransaction transaction)
    {
        VerifySchema(connection, transaction);
        NativeSqliteConnectionPolicy.VerifyStoreIdentity(connection, ApplicationId, transaction);
        using var query = connection.CreateCommand(); query.Transaction = transaction;
        query.CommandText = CredentialQuery;
        using var reader = query.ExecuteReader(); if (!reader.Read() || reader.GetInt64(1) is < 1 or > 32768) throw new CryptographicException();
        var generation = reader.GetInt64(0); var ciphertext = (byte[])reader[2];
        if (generation < 1 || ciphertext.Length is < 1 or > 32768 || reader.Read()) throw new CryptographicException();
        var plaintext = protection.Unprotect(ciphertext);
        try
        {
            var record = NativeStoredRecord.Decode(plaintext, profile.Digest);
            try { if (record.Generation != generation) throw new CryptographicException(); if (record.Stage == NativeCredentialStage.Active) profile.Verify(record, Now(), false); return record; }
            catch { record.Dispose(); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
    private void Check() { if (Volatile.Read(ref poisoned) != 0) throw new CryptographicException(); profile.Check(); }
    private void CheckAfterClose(long lastUpdated)
    {
        // Result publication follows successful disposal and fresh metadata/context
        // validation. This is not atomic SQLite/VFS identity admission.
        PrivateNativeStoragePath.ValidateDirectory(Path.GetDirectoryName(path)!);
        PrivateNativeStoragePath.ValidateFile(path);
        Check();
        if (Now() < lastUpdated) throw new CryptographicException();
    }
    private long Now() { var now = clock.GetUtcNow().ToUnixTimeSeconds(); if (now < 0) throw new CryptographicException(); return now; }
    private void CheckTime(NativeStoredRecord record) { if (record.Updated < record.Created || Now() < record.Updated) throw new CryptographicException(); }
    private SqliteConnection Connect(bool existing = true)
    {
        PrivateNativeStoragePath.ValidateDirectory(Path.GetDirectoryName(path)!); PrivateNativeStoragePath.ValidateFile(path);
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path,
            Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Private, Pooling = false, DefaultTimeout = 1 }.ToString());
        try
        {
            connection.Open();
            NativeSqliteConnectionPolicy.Apply(connection);
            Execute(connection, null, "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON");
            if (!existing) Execute(connection, null, "PRAGMA journal_mode=DELETE");
            NativeSqliteConnectionPolicy.VerifyDeleteJournal(connection);
            if (existing)
            {
                VerifySchema(connection);
                NativeSqliteConnectionPolicy.VerifyStoreIdentity(connection, ApplicationId);
            }
            return connection;
        }
        catch { connection.Dispose(); throw; }
    }
    private static void VerifySchema(SqliteConnection connection, SqliteTransaction? transaction = null)
    {
        var expected = new Dictionary<string, string> { ["credential"] = Schema, ["replacement"] = ReplacementSchema };
        var seen = new HashSet<string>(StringComparer.Ordinal);
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        // Bounded values and rows; never exclude unknown sqlite_* objects.
        command.CommandText = "SELECT CASE WHEN typeof(type)='text' AND length(CAST(type AS BLOB)) BETWEEN 1 AND 16 THEN type ELSE '' END,CASE WHEN typeof(name)='text' AND length(CAST(name AS BLOB)) BETWEEN 1 AND 128 THEN name ELSE '' END,CASE WHEN typeof(tbl_name)='text' AND length(CAST(tbl_name AS BLOB)) BETWEEN 1 AND 128 THEN tbl_name ELSE '' END,CASE WHEN typeof(sql)='text' AND length(CAST(sql AS BLOB)) BETWEEN 1 AND 4096 THEN sql ELSE '' END FROM sqlite_master ORDER BY name LIMIT 5";
        using var reader = command.ExecuteReader();
        if (reader.FieldCount != 4) throw new CryptographicException();
        while (reader.Read())
        {
            var values = new string[4];
            for (var i = 0; i < 4; i++)
            {
                if (reader.GetValue(i) is not string text || text.Length == 0 || text.Length > (i == 3 ? 4096 : i == 0 ? 16 : 128))
                    throw new CryptographicException();
                foreach (var character in text) if (character < 0x20 || character > 0x7e) throw new CryptographicException();
                values[i] = text;
            }
            if (values[0] != "table" || values[2] != values[1] || !expected.TryGetValue(values[1], out var sql) ||
                values[3] != sql || !seen.Add(values[1])) throw new CryptographicException();
        }
        if (seen.Count != expected.Count || reader.NextResult()) throw new CryptographicException();
    }
    private static void CommitChecked(SqliteConnection connection, SqliteTransaction transaction)
    {
        // Check this transaction's schema, including enrollment, immediately
        // before commit. The caller retains its uncertainty/poisoning boundary.
        VerifySchema(connection, transaction);
        NativeSqliteConnectionPolicy.VerifyStoreIdentity(connection, ApplicationId, transaction);
        transaction.Commit();
    }
    private static void Execute(SqliteConnection connection, SqliteTransaction? transaction, string sql)
    { using var command = connection.CreateCommand(); command.Transaction = transaction; command.CommandText = sql; command.ExecuteNonQuery(); }
}
