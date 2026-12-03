// I_Mortal native database-service CLIENT, not a database engine/credential host.
using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;

namespace IMortal.NativeDeviceSession.Server;

public sealed class I_MortalSqlNativeBackendClient : IAuthenticationSqlNativeBackendV2
{
    private readonly I_MortalAuthenticationSqlChannel database;
    public I_MortalSqlNativeBackendClient(I_MortalEnrolledPublicChannel channel,I_MortalAdmissionScope scope)
    {database=new(channel,scope,true);}
    public async Task<bool> ReserveAsync(AuthenticationSqlBrokerOperationV2 operation,CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            if(operation is null || operation.Operation!="authentication-request.reserve-v2")throw new FormatException();
            var response=await database.ExchangeOnceAsync(I_MortalSqlAdmissionClient.OperationWire(operation),ct).ConfigureAwait(false);
            var value=I_MortalPublicWire.Parse(response,12288);
            // Native channel validates exact reply bindings. A true status is
            // not authenticated commit/checkpoint evidence or permission.
            return value["status"]=="inserted";
        }
        catch {throw new InvalidOperationException("I_MORTAL_NATIVE_DATABASE_DENIED_OR_UNCERTAIN");}
    }
    public async Task<AuthenticationRequestSqlRowV2?> ConsumeAsync(AuthenticationSqlBrokerOperationV2 operation,CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            if(operation is null || operation.Operation!="authentication-request.consume-v2")throw new FormatException();
            var response=await database.ExchangeOnceAsync(I_MortalSqlAdmissionClient.OperationWire(operation),ct).ConfigureAwait(false);
            var value=I_MortalPublicWire.Parse(response,12288);
            if(value["status"]=="missing")return null;
            var request=I_MortalPublicWire.Decode(value["request"],4096);
            var expires=long.Parse(value["expires_at"],NumberStyles.None,CultureInfo.InvariantCulture);
            return new AuthenticationRequestSqlRowV2(request,expires);
        }
        catch {throw new InvalidOperationException("I_MORTAL_NATIVE_DATABASE_DENIED_OR_UNCERTAIN");}
    }
}
