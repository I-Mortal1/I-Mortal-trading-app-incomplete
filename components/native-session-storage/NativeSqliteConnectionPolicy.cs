using Microsoft.Data.Sqlite;
using SQLitePCL;
using System.Security.Cryptography;

namespace IMortal.NativeSessionStorage;

// Applied immediately after opening, before any application SQL. This does not
// replace private filesystem validation or make SQLite's VFS opens atomic.
internal static class NativeSqliteConnectionPolicy
{
    internal static void Apply(SqliteConnection connection)
    {
        var handle = connection.Handle ?? throw new CryptographicException("Native database connection unavailable.");
        foreach (var (option, value) in new[] {
            (raw.SQLITE_DBCONFIG_DEFENSIVE, 1), (raw.SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0),
            (raw.SQLITE_DBCONFIG_WRITABLE_SCHEMA, 0), (raw.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0),
            (raw.SQLITE_DBCONFIG_DQS_DDL, 0), (raw.SQLITE_DBCONFIG_DQS_DML, 0),
            (raw.SQLITE_DBCONFIG_ENABLE_TRIGGER, 0), (raw.SQLITE_DBCONFIG_ENABLE_VIEW, 0),
            (raw.SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, 0) })
            if (raw.sqlite3_db_config(handle, option, value, out var actual) != raw.SQLITE_OK || actual != value)
                throw new CryptographicException("Native database security policy unavailable.");
        foreach (var (option, value) in new[] {
            (raw.SQLITE_LIMIT_LENGTH, 65536), (raw.SQLITE_LIMIT_SQL_LENGTH, 8192),
            (raw.SQLITE_LIMIT_COLUMN, 32), (raw.SQLITE_LIMIT_EXPR_DEPTH, 32),
            (raw.SQLITE_LIMIT_COMPOUND_SELECT, 8), (raw.SQLITE_LIMIT_ATTACHED, 0),
            (raw.SQLITE_LIMIT_VARIABLE_NUMBER, 16), (raw.SQLITE_LIMIT_TRIGGER_DEPTH, 0),
            (raw.SQLITE_LIMIT_WORKER_THREADS, 0) })
        {
            raw.sqlite3_limit(handle, option, value);
            if (raw.sqlite3_limit(handle, option, -1) != value)
                throw new CryptographicException("Native database resource limits unavailable.");
        }
        // Fixed internal SQL only. Verify effective settings before application SQL;
        // successful PRAGMA execution alone does not establish support.
        RequireInteger(connection, "SELECT sqlite_compileoption_used('TEMP_STORE=0')", 0);
        foreach (var (name, value) in new[] {
            ("temp_store", 2), ("synchronous", 3), ("secure_delete", 1), ("cell_size_check", 1), ("busy_timeout", 1000) })
        {
            using var command = connection.CreateCommand();
            command.CommandText = $"PRAGMA {name}={value}"; command.ExecuteNonQuery();
            RequireInteger(connection, $"PRAGMA {name}", value);
        }
    }
    internal static void VerifyStoreIdentity(SqliteConnection connection, int applicationId, SqliteTransaction? transaction = null)
    {
        RequireInteger(connection, "PRAGMA application_id", applicationId, transaction);
        RequireInteger(connection, "PRAGMA user_version", 3, transaction);
    }
    internal static void VerifyDeleteJournal(SqliteConnection connection)
    {
        using var command = connection.CreateCommand(); command.CommandText = "PRAGMA journal_mode";
        using var reader = command.ExecuteReader();
        if (reader.FieldCount != 1 || !reader.Read() || reader.GetValue(0) is not string value ||
            value != "delete" || reader.Read() || reader.NextResult())
            throw new CryptographicException("Native database journal policy unavailable.");
    }
    private static void RequireInteger(SqliteConnection connection, string sql, long expected, SqliteTransaction? transaction = null)
    {
        using var command = connection.CreateCommand(); command.CommandText = sql;
        command.Transaction = transaction;
        using var reader = command.ExecuteReader();
        if (reader.FieldCount != 1 || !reader.Read() || reader.GetValue(0) is not long actual ||
            actual != expected || reader.Read() || reader.NextResult())
            throw new CryptographicException("Native database effective policy unavailable.");
    }
}
