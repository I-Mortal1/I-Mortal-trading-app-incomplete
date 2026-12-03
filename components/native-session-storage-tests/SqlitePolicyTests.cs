using IMortal.NativeSessionStorage;
using Microsoft.Data.Sqlite;

internal static class SqlitePolicyTests
{
    internal static int Run()
    {
        var checks = 0;
        using var connection = new SqliteConnection("Data Source=:memory:"); connection.Open();
        object? Sql(string text) { using var command = connection.CreateCommand(); command.CommandText = text; return command.ExecuteScalar(); }
        void Check(bool value) { if (!value) throw new Exception("SQLite policy check failed."); checks++; }
        void Reject(string text) { try { Sql(text); } catch (SqliteException) { checks++; return; } throw new Exception("Restricted SQLite operation accepted."); }
        // Exercise behavior regardless of provider defaults; do not assume an unsafe default.
        Check((string?)Sql("SELECT 'text_before_hardening'") == "text_before_hardening");
        Sql("CREATE TABLE test(value INTEGER); CREATE VIEW test_view AS SELECT value FROM test; CREATE TRIGGER test_trigger AFTER INSERT ON test BEGIN SELECT RAISE(ABORT,'synthetic trigger'); END;");
        NativeSqliteConnectionPolicy.Apply(connection);
        Reject("SELECT \"text_after_hardening\"");
        Reject("ATTACH DATABASE ':memory:' AS extra");
        Reject("SELECT * FROM test_view");
        Reject("SELECT load_extension('synthetic-unavailable-extension')");
        Reject("SELECT zeroblob(65537)");
        Reject("SELECT ?17");
        Reject("SELECT 1 --" + new string(' ', 8200));
        Reject("SELECT " + string.Join(',', Enumerable.Repeat("1", 33)));
        Reject(string.Join(" UNION ALL ", Enumerable.Repeat("SELECT 1", 9)));
        // The store never relies on triggers; injected triggers must not execute.
        Sql("INSERT INTO test VALUES(1)"); Check(Convert.ToInt64(Sql("SELECT count(*) FROM test")) == 1);
        Sql("PRAGMA writable_schema=ON"); Reject("UPDATE sqlite_schema SET sql='synthetic' WHERE name='test'");
        var before = Convert.ToInt64(Sql("PRAGMA schema_version")); Sql("PRAGMA schema_version=12345"); Check(Convert.ToInt64(Sql("PRAGMA schema_version")) == before);
        // Required small parameterized encrypted records still work within the limits.
        Sql("CREATE TABLE blobs(value BLOB)");
        using (var command = connection.CreateCommand()) { command.CommandText = "INSERT INTO blobs VALUES($value)"; command.Parameters.AddWithValue("$value", new byte[32768]); Check(command.ExecuteNonQuery() == 1); }
        Check(Convert.ToInt64(Sql("SELECT length(value) FROM blobs")) == 32768);
        return checks;
    }
}
