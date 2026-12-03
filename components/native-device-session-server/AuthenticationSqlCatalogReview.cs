using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IMortal.NativeDeviceSession.Server;

// I_Mortal PUBLIC canonical metadata check. Not a connection, credential, native
// admission token or proof that caller-supplied expected pins are trustworthy.
public sealed class AuthenticationSqlCatalogReview
{
    private static readonly string[] Fields=["database","database_create","database_owner","database_temp","functions","login_role","memberships",
        "owner_role","owner_role_flags","protocol","public_schema_create","public_schema_usage","replication_parameter_alter_system","replication_parameter_set","replication_role","role_flags","schema",
        "schema_create","schema_usage","session_role","tables","tls","transaction_read_only"];
    private static readonly string[] Signatures=["imortal_authentication_requests_v2.consume(bytea)","imortal_authentication_requests_v2.reserve(bytea,bytea,bigint,bytea)"];
    public string Kind=>"unverified-public-authentication-sql-catalog-review";
    public string CatalogDigest { get; }
    public string RuntimeRole { get; }
    public string SchemaOwner { get; }
    private AuthenticationSqlCatalogReview(string digest,string role,string owner){CatalogDigest=digest;RuntimeRole=role;SchemaOwner=owner;}
    private static bool Hash(string value)=>Regex.IsMatch(value,"\\A[a-f0-9]{64}\\z",RegexOptions.CultureInvariant);
    public static AuthenticationSqlCatalogReview Inspect(ReadOnlySpan<byte> input,string expectedSha256)
    {
        try
        {
            if(input.Length is <1 or >32768||expectedSha256 is null||!Hash(expectedSha256))throw new FormatException();
            var bytes=input.ToArray();using var document=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=4});
            var value=document.RootElement;
            if(value.ValueKind!=JsonValueKind.Object)throw new FormatException();
            var properties=value.EnumerateObject().ToArray();if(!properties.Select(p=>p.Name).SequenceEqual(Fields))throw new FormatException();
            string S(string key)=>value.GetProperty(key).GetString()??throw new FormatException();
            bool Is(string key,bool expected)=>value.GetProperty(key).ValueKind==(expected?JsonValueKind.True:JsonValueKind.False);
            var role=S("login_role");var owner=S("owner_role");
            if(!Regex.IsMatch(role,"\\A[a-z][a-z0-9_@.-]{0,126}\\z",RegexOptions.CultureInvariant)||
                !Regex.IsMatch(owner,"\\A[a-z][a-z0-9_@.-]{0,126}\\z",RegexOptions.CultureInvariant)||role==owner||S("session_role")!=role||
                S("protocol")!="imortal-authentication-sql-catalog-v2"||S("database")!="imortal_native_auth"||S("schema")!="imortal_authentication_requests_v2"||S("replication_role")!="origin"||
                !Is("tls",true)||!Is("schema_usage",true))throw new FormatException();
            foreach(var key in new[]{"database_create","database_owner","database_temp","public_schema_create","public_schema_usage","replication_parameter_alter_system","replication_parameter_set","schema_create","transaction_read_only"})
                if(!Is(key,false))throw new FormatException();
            var memberships=value.GetProperty("memberships");if(memberships.ValueKind!=JsonValueKind.Array||memberships.GetArrayLength()!=0)throw new FormatException();
            foreach(var key in new[]{"role_flags","owner_role_flags"})
            {
                var flags=value.GetProperty(key);if(flags.ValueKind!=JsonValueKind.Array||flags.GetArrayLength()!=6)throw new FormatException();
                for(var i=0;i<6;i++)if(flags[i].ValueKind!=(key=="role_flags"&&i==0?JsonValueKind.True:JsonValueKind.False))throw new FormatException();
            }
            var functions=value.GetProperty("functions");var tables=value.GetProperty("tables");
            if(functions.ValueKind!=JsonValueKind.Array||functions.GetArrayLength()!=2||tables.ValueKind!=JsonValueKind.Array||tables.GetArrayLength()!=2)throw new FormatException();
            for(var i=0;i<2;i++)
            {
                var row=functions[i];var table=tables[i];
                if(row.ValueKind!=JsonValueKind.Array||row.GetArrayLength()!=8||row[0].GetString()!=Signatures[i]||row[1].GetString()!=owner||
                    row[2].ValueKind!=JsonValueKind.String||!Hash(row[2].GetString()!)||row[2].GetString()==new string('0',64)||
                    row[3].ValueKind!=JsonValueKind.True||row[4].GetString()!="search_path=pg_catalog"||row[5].ValueKind!=JsonValueKind.True||
                    row[6].ValueKind!=JsonValueKind.False||row[7].ValueKind!=JsonValueKind.False)throw new FormatException();
                if(table.ValueKind!=JsonValueKind.Array||table.GetArrayLength()!=9||table[0].GetString()!=(i==0?"limits":"requests")||table[1].GetString()!=owner)throw new FormatException();
                for(var j=2;j<9;j++)if(table[j].ValueKind!=JsonValueKind.False)throw new FormatException();
            }
            var canonical=JsonSerializer.SerializeToUtf8Bytes(new SortedDictionary<string,JsonElement>(properties.ToDictionary(p=>p.Name,p=>p.Value,StringComparer.Ordinal),StringComparer.Ordinal));
            var actual=Convert.ToHexStringLower(SHA256.HashData(bytes));
            if(!canonical.AsSpan().SequenceEqual(bytes)||actual!=expectedSha256)throw new FormatException();
            return new(actual,role,owner);
        }
        catch{throw new FormatException("AUTHENTICATION_SQL_CATALOG_DENIED");}
    }
}
