using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;

namespace IMortal.WindowsDeviceHost;

// Private inherited stdio only: no listening port, shell, URL-selected executable
// or browser-supplied account/session. Config belongs to the trusted installation.
// I_Mortal publication contract: the trusted runtime must rotate opaque session
// handles on account/device change and jointly verify release/revocation at
// protected signing and result publication. Navigation cancellation is not that proof.
public sealed class NativeWorker(HostOptions options, Func<byte[],CancellationToken,Task<byte[]>>? tradingProofProvider=null) : IDisposable
{
    internal static bool IsWireId(string? value)=>value is { Length: 36 }&&Guid.TryParseExact(value,"D",out _);
    // I_Mortal raw JSON guard: JsonDocument preserves duplicate properties.
    private static JsonDocument ParseUnique(string raw,int limit=262000)
    {
        if (raw is null || limit<1 || limit>262000 || raw.Length>limit || Encoding.UTF8.GetByteCount(raw)>limit) throw new InvalidOperationException();
        var document=JsonDocument.Parse(raw,new JsonDocumentOptions { MaxDepth=64 });
        try { Check(document.RootElement); return document; }
        catch { document.Dispose(); throw; }
        static void Check(JsonElement value)
        {
            if(value.ValueKind==JsonValueKind.Object)
            {
                var names=new HashSet<string>(StringComparer.Ordinal);
                foreach(var property in value.EnumerateObject())
                {
                    if(!names.Add(property.Name))throw new InvalidOperationException();
                    Check(property.Value);
                }
            }
            else if(value.ValueKind==JsonValueKind.Array)
                foreach(var child in value.EnumerateArray())Check(child);
            else if(value.ValueKind==JsonValueKind.Number &&
                    (!value.TryGetDouble(out var number)||!double.IsFinite(number)))
                throw new InvalidOperationException();
        }
    }
    private static void RequireAcceptedWorkerIsolation()
    {
        throw new InvalidOperationException("NATIVE_HOST_INTEGRATION_REQUIRED");
    }
    private Process? process;
    // Shared by WebView ingress and the worker boundary; no coercive fields.
    internal static JsonDocument ParseRequest(string raw)
    {
        var document=ParseUnique(raw,32768);
        try
        {
            var root=document.RootElement;
            if(root.ValueKind!=JsonValueKind.Object ||
               root.EnumerateObject().Any(p=>!new[]{"channel","id","method","payload"}.Contains(p.Name)) ||
               root.GetProperty("channel").GetString()!="imortal.trading.v1" ||
               !IsWireId(root.GetProperty("id").GetString()) ||
               root.GetProperty("method").ValueKind!=JsonValueKind.String ||
               string.IsNullOrEmpty(root.GetProperty("method").GetString()) ||
               root.TryGetProperty("payload",out var payload)&&payload.ValueKind!=JsonValueKind.Object)
                throw new InvalidOperationException();
            if(!SigningValuesAllowed(root))throw new InvalidOperationException();
            return document;
        }
        catch { document.Dispose();throw; }
    }
    private static bool SigningValuesAllowed(JsonElement root)
    {
        var field=root.GetProperty("method").GetString() switch {
            "chat-transaction-prepare"=>"intent", "chat-transaction-execute"=>"requestId",
            "agent-start"=>"connectionId", "chat-agent-start"=>"selection", _=>null };
        if(field is null)return true;
        if(!root.TryGetProperty("payload",out var payload)||payload.ValueKind!=JsonValueKind.Object||
           payload.EnumerateObject().Count()!=1||!payload.TryGetProperty(field,out var value))return false;
        if(field=="selection")
        {
            var fields=new[]{"action","exchangeId","network","mode","tradeExpiry","market","limits"};
            if(value.ValueKind!=JsonValueKind.Object||value.EnumerateObject().Count()!=7||!fields.All(k=>value.TryGetProperty(k,out _))||
               !fields.Where(k=>k!="limits").All(k=>value.GetProperty(k).ValueKind==JsonValueKind.String&&value.GetProperty(k).GetString() is {Length: >=1 and <=2048}))return false;
            var market=value.GetProperty("market").GetString()!;
            bool Match(string v,string pattern)=>System.Text.RegularExpressions.Regex.IsMatch(v,@"\A(?:"+pattern+@")\z");
            if(value.GetProperty("action").GetString()!="start"||!new[]{"paper","live"}.Contains(value.GetProperty("mode").GetString())||
               !new[]{"1h","2h","4h","8h","12h","1d","3d","1w","2w","1mo","2mo","3mo","6mo"}.Contains(value.GetProperty("tradeExpiry").GetString())||
               !Match(market,@"[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}/[A-Za-z0-9$+@][A-Za-z0-9$+@._:-]{0,79}")||market.Split('/')[0]==market.Split('/')[1])return false;
            var l=value.GetProperty("limits");
            if(l.ValueKind!=JsonValueKind.Object)return false;
            bool TextNumber(string k,string pattern)=>l.TryGetProperty(k,out var n)&&n.ValueKind==JsonValueKind.String&&Match(n.GetString()!,pattern);
            if(l.TryGetProperty("maxInputUnits",out _))return l.EnumerateObject().Count()==3&&
                TextNumber("maxInputUnits",@"[1-9][0-9]{0,77}")&&TextNumber("maxTotalInputUnits",@"[1-9][0-9]{0,77}")&&
                string.CompareOrdinal(l.GetProperty("maxTotalInputUnits").GetString()!.PadLeft(78,'0'),l.GetProperty("maxInputUnits").GetString()!.PadLeft(78,'0'))>=0&&
                l.TryGetProperty("maxSlippageBps",out var bps)&&bps.ValueKind==JsonValueKind.Number&&bps.TryGetDouble(out var b)&&double.IsFinite(b)&&b>=0&&b<=10000&&Math.Truncate(b)==b;
            string Scaled(string k){var p=l.GetProperty(k).GetString()!.Split('.');return p[0].PadLeft(24,'0')+(p.Length==2?p[1]:"").PadRight(18,'0');}
            return l.TryGetProperty("maxNotional",out _)&&l.TryGetProperty("maxTotalNotional",out _)&&l.EnumerateObject().All(p=>
                new[]{"maxNotional","maxTotalNotional","maxAmount"}.Contains(p.Name)&&TextNumber(p.Name,@"(?:0|[1-9][0-9]{0,23})(?:\.[0-9]{1,18})?")&&System.Text.RegularExpressions.Regex.IsMatch(p.Value.GetString()!,"[1-9]"))&&
                string.CompareOrdinal(Scaled("maxTotalNotional"),Scaled("maxNotional"))>=0;
        }
        if(field=="intent")
        {
            if(value.ValueKind!=JsonValueKind.Object||!value.TryGetProperty("action",out var action)||
               action.ValueKind!=JsonValueKind.String||!new[]{"swap","sell","send","buy"}.Contains(action.GetString()))return false;
            if(value.TryGetProperty("amount",out var amount)&&
               (amount.ValueKind!=JsonValueKind.String||!System.Text.RegularExpressions.Regex.IsMatch(amount.GetString()!,@"\A(?:0|[1-9][0-9]{0,23})(?:\.[0-9]{1,18})?\z")||
                !System.Text.RegularExpressions.Regex.IsMatch(amount.GetString()!,"[1-9]")))return false;
            return value.EnumerateObject().All(p=>new[]{"action","network","asset","amount","recipient","outputAsset","exchangeId"}.Contains(p.Name)&&
                p.Value.ValueKind==JsonValueKind.String&&p.Value.GetString() is { Length: >=1 and <=2048 });
        }
        return value.ValueKind==JsonValueKind.String&&IsWireId(value.GetString());
    }
    private readonly object lifecycle = new();
    private readonly SemaphoreSlim requests = new(1,1);
    private bool stopped;
    private readonly CancellationTokenSource workerLifetime = new();
    public async Task<string?> Request(string message, string origin, CancellationToken cancellationToken=default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        RequireAcceptedWorkerIsolation();
        if (!await requests.WaitAsync(0,cancellationToken)) throw new InvalidOperationException("Native operation already active.");
        try { return await RequestOwned(message,origin,cancellationToken); }
        finally { requests.Release(); }
    }
    private async Task<string?> RequestOwned(string message,string origin,CancellationToken cancellationToken)
    {
        RequireAcceptedWorkerIsolation();
        try
        {
        cancellationToken.ThrowIfCancellationRequested();
        using var parsed = ParseRequest(message);
        var id = parsed.RootElement.GetProperty("id").GetString();
        Process active;
        lock(lifecycle)
        {
        if(stopped)throw new InvalidOperationException("Native worker unavailable.");
        if (process is null)
        {
            var start = new ProcessStartInfo(options.WorkerExecutable!) {
                UseShellExecute=false, CreateNoWindow=true, RedirectStandardInput=true,
                RedirectStandardOutput=true, RedirectStandardError=true,
                StandardOutputEncoding=Encoding.UTF8, StandardInputEncoding=new UTF8Encoding(false)
            };
            foreach (var argument in options.WorkerArguments ?? []) start.ArgumentList.Add(argument);
            // No exchange credentials are passed in environment variables by this host.
            start.Environment.Clear();
            foreach (var name in new[]{"USERPROFILE","LOCALAPPDATA","TEMP","TMP"})
                if (Environment.GetEnvironmentVariable(name) is { } value) start.Environment[name]=value;
            // Resolve system locations from the OS, not a parent-controlled PATH
            // or SystemRoot override. This is environment hygiene, not a sandbox.
            if(OperatingSystem.IsWindows())
            {
                var system=Environment.GetFolderPath(Environment.SpecialFolder.System);
                var windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if(!Path.IsPathFullyQualified(system)||!Path.IsPathFullyQualified(windows))throw new InvalidOperationException("Native system paths unavailable.");
                start.Environment["PATH"]=system;
                start.Environment["SystemRoot"]=windows;
                start.Environment["WINDIR"]=windows;
            }
            else start.Environment["PATH"]="/usr/bin:/bin";
            var started = Process.Start(start) ?? throw new InvalidOperationException();
            process = started;
            // Drain stderr without rendering or retaining potentially sensitive diagnostics.
            _ = Task.Run(async () => { try { var buffer = new char[1024]; while (await started.StandardError.ReadAsync(buffer) > 0) { } } catch (ObjectDisposedException) { } catch (System.IO.IOException) { } catch (InvalidOperationException) { } });
        }
        active=process;
        }
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken,workerLifetime.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(110));
            deadline.Token.ThrowIfCancellationRequested();
            await active.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new {sourceOrigin=origin,message=parsed.RootElement}).AsMemory(), deadline.Token);
            await active.StandardInput.FlushAsync(deadline.Token);
            // Compatibility parameter only: never invoke a worker-selected
            // raw-byte signer. Typed independently admitted approval is required.
            _ = tradingProofProvider;
            var line=await ReadBoundedLine(active.StandardOutput,deadline.Token);
            using (var candidate=ParseUnique(line))
            {
                if(candidate.RootElement.GetProperty("channel").GetString()=="imortal.trading-proof.v1")
                    throw new InvalidOperationException("INDEPENDENT_APPROVAL_KEY_REQUIRED");
            }
            using var reply = ParseUnique(line);
            NativeReplyPolicy.RequireEnvelope(reply.RootElement,id!);
            NativeReplyPolicy.RequireResult(reply.RootElement,parsed.RootElement.GetProperty("method").GetString()!);
            if (reply.RootElement.GetProperty("channel").GetString() != "imortal.trading.v1"
                || reply.RootElement.GetProperty("id").GetString() != id) throw new InvalidOperationException();
            NativeReplyPolicy.RequirePublic(reply.RootElement);
            deadline.Token.ThrowIfCancellationRequested();
            return line;
        }
        catch { Dispose(); throw new InvalidOperationException("Native operation failed or uncertain; no retry attempted."); } // Never retry a possibly accepted order.
    }
    private static async Task<string> ReadBoundedLine(System.IO.StreamReader reader, CancellationToken token)
    {
        var result = new StringBuilder(); var character = new char[1];
        while (result.Length < 262144)
        {
            if (await reader.ReadAsync(character.AsMemory(), token) == 0) throw new System.IO.EndOfStreamException();
            if (character[0] == '\n') return result.ToString();
            result.Append(character[0]);
        }
        throw new InvalidOperationException("Native reply exceeded the limit.");
    }
    public void Dispose()
    {
        Process? previous;
        lock(lifecycle) { stopped=true; previous=process; process=null; }
        try { workerLifetime.Cancel(); } catch (AggregateException) { }
        if (previous is null) return;
        try { if (!previous.HasExited) previous.Kill(true); }
        catch (InvalidOperationException) { }
        finally { previous.Dispose(); }
    }
}

// Checked after JSON parsing and before any data reaches WebView content.
internal static class NativeReplyPolicy
{
    internal static void RequireResult(JsonElement reply,string method)
    {
        if(method!="enroll"&&method!="status"||reply.GetProperty("ok").ValueKind==JsonValueKind.False)return;
        var result=reply.GetProperty("result");
        static bool Bool(JsonElement value)=>value.ValueKind==JsonValueKind.True||value.ValueKind==JsonValueKind.False;
        static bool Text(JsonElement value,int max)=>value.ValueKind==JsonValueKind.String&&value.GetString() is { } text&&text.Length>=1&&text.Length<=max;
        static bool Time(JsonElement value)=>value.ValueKind==JsonValueKind.Number&&value.TryGetDouble(out var number)&&number>0&&number<=9007199254740991d&&number==Math.Truncate(number);
        static bool Known(JsonElement value,string[] required,params string[] optional)=>value.ValueKind==JsonValueKind.Object&&required.All(k=>value.TryGetProperty(k,out _))&&value.EnumerateObject().All(p=>required.Contains(p.Name)||optional.Contains(p.Name));
        static bool Expiry(JsonElement value)=>value.ValueKind==JsonValueKind.Null||value.ValueKind==JsonValueKind.String&&new[]{"1h","2h","4h","8h","12h","1d","3d","1w","2w","1mo","2mo","3mo","6mo"}.Contains(value.GetString());
        if(method=="enroll")
        {
            if(!Known(result,new[]{"ownerDeviceId","deviceAuthenticated","paperReady","liveEnrollmentReady","liveAuthorized","expiresAt"})||
               !Text(result.GetProperty("ownerDeviceId"),256)||!System.Text.RegularExpressions.Regex.IsMatch(result.GetProperty("ownerDeviceId").GetString()!,@"\A[A-Za-z0-9_.:@+-]+\z")||
               !new[]{"deviceAuthenticated","paperReady","liveEnrollmentReady"}.All(k=>Bool(result.GetProperty(k)))||
               result.GetProperty("liveAuthorized").ValueKind!=JsonValueKind.False||!Time(result.GetProperty("expiresAt")))throw new InvalidOperationException();
            return;
        }
        if(result.ValueKind!=JsonValueKind.Array||result.GetArrayLength()>100)throw new InvalidOperationException();
        foreach(var row in result.EnumerateArray())
        {
            if(row.ValueKind!=JsonValueKind.Object)throw new InvalidOperationException();
            var agent=row.TryGetProperty("tradingAuthorized",out _)||row.TryGetProperty("appLoginAllowed",out _);
            if(agent)
            {
                if(!Known(row,new[]{"connectionId","exchangeId","mode","expiresAt","connected","tradingAuthorized","appLoginAllowed"})||
                   row.GetProperty("tradingAuthorized").ValueKind!=JsonValueKind.True||row.GetProperty("appLoginAllowed").ValueKind!=JsonValueKind.False)throw new InvalidOperationException();
            }
            else if(!Known(row,new[]{"connectionId","exchangeId","network","tradeExpiry","mode","expiresAt","connected"},"market")||
                    !Text(row.GetProperty("network"),128)||!Expiry(row.GetProperty("tradeExpiry"))||row.TryGetProperty("market",out var market)&&!Text(market,161))throw new InvalidOperationException();
            var mode=row.GetProperty("mode");var connected=row.GetProperty("connected");
            if(row.GetProperty("connectionId").ValueKind!=JsonValueKind.String||!NativeWorker.IsWireId(row.GetProperty("connectionId").GetString())||
               !Text(row.GetProperty("exchangeId"),40)||mode.ValueKind!=JsonValueKind.String||!new[]{"paper","live"}.Contains(mode.GetString())||
               !Time(row.GetProperty("expiresAt"))||!Bool(connected)||mode.GetString()=="paper"&&connected.ValueKind==JsonValueKind.True)throw new InvalidOperationException();
        }
    }
    // I_Mortal public error catalog BEGIN
    private static readonly HashSet<string> PublicErrorCodes = new(StringComparer.Ordinal) {
        "ACCOUNT_CONTEXT_CHANGED",
        "AGENT_RUNTIME_NOT_CONFIGURED",
        "AGENT_SESSION_BIOMETRIC_REQUIRED",
        "AGENT_START_UNCONFIRMED",
        "AUTHENTICATED_NATIVE_SESSION_REQUIRED",
        "BANKR_ACCOUNT_CONSENT_REQUIRED",
        "BANKR_ACCOUNT_FLOW_EXPIRED",
        "BANKR_ACCOUNT_RATE_LIMITED",
        "BANKR_ACCOUNT_RECONCILIATION_REQUIRED",
        "BANKR_ACCOUNT_UNAVAILABLE",
        "BANKR_ACCOUNT_UNCERTAIN",
        "BANKR_CLUB_ALREADY_MEMBER",
        "BANKR_CLUB_CHAIN_UNAVAILABLE",
        "BANKR_CLUB_CHECKOUT_ACTIVE",
        "BANKR_CLUB_CHECKOUT_NOT_FOUND",
        "BANKR_CLUB_CONSENT_REQUIRED",
        "BANKR_CLUB_EMBEDDED_BALANCE_PRESENT",
        "BANKR_CLUB_FUNDING_REQUIRED",
        "BANKR_CLUB_FUNDING_UNVERIFIED",
        "BANKR_CLUB_INVALID_REQUEST",
        "BANKR_CLUB_PAYMENT_UNCERTAIN",
        "BANKR_CLUB_PRICE_INCREASED",
        "BANKR_CLUB_REVIEW_EXPIRED",
        "BANKR_CLUB_UNAVAILABLE",
        "BANKR_CLUB_UNVERIFIED_QUOTE",
        "BANKR_CONFIGURATION_REQUIRED",
        "BANKR_CREDITS_REQUIRED",
        "BANKR_CREDITS_UNAVAILABLE",
        "BANKR_CREDIT_CONSENT_REQUIRED",
        "BANKR_CREDIT_INVALID_REQUEST",
        "BANKR_CREDIT_REVIEW_EXPIRED",
        "BANKR_CREDIT_TOPUP_ACTIVE",
        "BANKR_CREDIT_TOPUP_NOT_CONFIGURED",
        "BANKR_CREDIT_TOPUP_REJECTED",
        "BANKR_CREDIT_TOPUP_UNCERTAIN",
        "BANKR_EMAIL_VERIFICATION_FAILED",
        "BANKR_MFA_REQUIRED",
        "BANKR_UNAVAILABLE",
        "CANCEL_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
        "CEX_BROKER_CURRENT_AUTHORIZATION_REQUIRED",
        "CEX_BROKER_OUTCOME_UNCERTAIN",
        "CEX_BROKER_PROGRAM_NOT_VERIFIED",
        "CEX_BROKER_RECONCILIATION_UNAVAILABLE",
        "CHAT_APPROVAL_CONSUMED",
        "CHAT_APPROVAL_EXPIRED",
        "CHAT_BIOMETRIC_REQUIRED",
        "CHAT_CONNECTIONS_REQUIRED",
        "CHAT_DATA_UNAVAILABLE",
        "CHAT_MESSAGE_INVALID",
        "CHAT_ONE_ACTION_AT_A_TIME",
        "CHAT_PLAN_INVALID",
        "CHAT_SECRET_REJECTED",
        "CHAT_TRANSACTION_NOT_CONFIGURED",
        "CHAT_TRANSACTION_UNCERTAIN",
        "CURRENT_REGISTRATION_CONSENT_AND_FEE_GRANT_REQUIRED",
        "DELEGATED_EXECUTION_NOT_CONFIGURED",
        "DELEGATED_SIGNER_MISMATCH",
        "DEVICE_ENROLLMENT_REQUIRED",
        "EVM_DEVICE_WALLET_BINDING_REQUIRED",
        "EXCHANGE_AUTHENTICATION_FAILED",
        "EXCHANGE_CONNECTION_FAILED",
        "EXCHANGE_NETWORK_UNAVAILABLE",
        "EXCHANGE_RATE_LIMITED",
        "FEE_CREDIT_REQUIRED",
        "FEE_ORDER_BINDING_UNCERTAIN",
        "FEE_RECONCILIATION_UNAVAILABLE",
        "FEE_RESERVATION_NOT_CURRENT",
        "FEE_SERVICE_OUTCOME_UNCERTAIN",
        "HYPERLIQUID_BUILDER_FEE_POLICY_REQUIRED",
        "INDEPENDENT_APPROVAL_KEY_REQUIRED",
        "INFERENCE_ACCOUNT_APPROVAL_CANCELLED",
        "INFERENCE_ACCOUNT_AUTHENTICATION_FAILED",
        "INFERENCE_ACCOUNT_BUSY",
        "INFERENCE_ACCOUNT_CHALLENGE_INVALID",
        "INFERENCE_ACCOUNT_CONSENT_REQUIRED",
        "INFERENCE_ACCOUNT_PROVIDER_ENROLLMENT_REQUIRED",
        "INFERENCE_ACCOUNT_RECONCILIATION_REQUIRED",
        "INFERENCE_ACCOUNT_SIGNER_REQUIRED",
        "INFERENCE_ACCOUNT_UNAVAILABLE",
        "INVALID_OAUTH_CALLBACK",
        "INVALID_OAUTH_STATE",
        "INVALID_PAPER_WORKSPACE",
        "INVALID_PUBLIC_MARKET",
        "INVALID_TRADE_EXPIRY",
        "INVALID_TRADING_GRANT",
        "KRAKEN_CLI_COMMAND_FAILED_NO_AUTOMATIC_RETRY",
        "KRAKEN_CLI_PAPER_MODE_NOT_CONFIRMED",
        "LIVE_EXECUTION_DISABLED",
        "MISSING_API_PASSPHRASE",
        "MISSING_LOCAL_EXCHANGE_CREDENTIALS",
        "NATIVE_CREDENTIAL_SETUP_REQUIRED",
        "NATIVE_DEX_DRIVER_NOT_CONFIGURED",
        "NATIVE_HOST_INTEGRATION_REQUIRED",
        "NATIVE_PREPARED_SWAP_EXECUTOR_REQUIRED",
        "NATIVE_PUBLIC_REPLY_REQUIRED",
        "OAUTH_APP_CONFIGURATION_REQUIRED",
        "OAUTH_AUTHORIZATION_CANCELLED",
        "OAUTH_SCOPE_VERIFICATION_REQUIRED",
        "OAUTH_TOKEN_EXCHANGE_FAILED",
        "OAUTH_TOKEN_EXPIRED",
        "OFFICIAL_CLI_PUBLIC_DATA_UNAVAILABLE",
        "ONBOARDING_ALREADY_ACTIVE",
        "ONECLAW_USER_AUTHORIZATION_REQUIRED",
        "ORDER_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
        "OWNER_DEVICE_AUTHORIZATION_REQUIRED",
        "OWNER_DEVICE_CONFIRMATION_REQUIRED",
        "OWNER_KEY_USE_FORBIDDEN",
        "PREPARED_SWAP_BUNDLE_REQUIRED",
        "PROTECTED_BASE_USDC_RESERVATION_REQUIRED",
        "PROTECTED_CEX_BROKER_SERVICES_REQUIRED",
        "PROTECTED_DEX_DELEGATION_REQUIRED",
        "PROTECTED_EXCHANGE_SIGNER_REQUIRED",
        "PROTECTED_JUPITER_EXECUTOR_REQUIRED",
        "PROTECTED_PLATFORM_FEE_SERVICES_REQUIRED",
        "PUBLIC_MARKET_PROVIDER_REQUIRED",
        "RAYDIUM_TOKEN_ACCOUNT_REQUIRED",
        "ROBINHOOD_TEE_REQUEST_REJECTED",
        "ROBINHOOD_TEE_SIGNATURE_REJECTED",
        "SIGNED_CURRENT_NATIVE_RELEASE_REQUIRED",
        "SIGNING_ROUTE_REQUIRED",
        "SOLANA_USER_FEE_PAYER_REQUIRED",
        "STALE_PUBLIC_TICKER",
        "SWAP_OUTCOME_UNCERTAIN_RECONCILIATION_REQUIRED",
        "TEE_PROTECTED_EXECUTION_REQUIRED",
        "TEE_PROTECTED_EGRESS_REQUIRED",
        "TEE_PROTECTED_EXECUTION_UNCERTAIN",
        "TEE_PROTECTED_INFERENCE_REQUIRED",
        "TRADE_ONLY_PERMISSION_VERIFICATION_REQUIRED",
        "TRADING_AUTHORIZATION_REQUIRED",
        "TRADING_GRANT_EXPIRED",
        "TRADING_GRANT_REVOKED",
        "TRADING_MODE_MISMATCH",
        "TRADING_PAIR_UNVERIFIED",
        "TRADING_STOPPED",
        "TRUSTED_CURRENT_TIME_REQUIRED",
        "UNSUPPORTED_PUBLIC_MARKET",
        "UNVERIFIED_DEX_CONFIGURATION",
        "UNVERIFIED_KRAKEN_CLI_BINARY",
        "UNVERIFIED_OFFICIAL_CLI",
        "UNVERIFIED_PUBLIC_TICKER",
        "VERIFIED_EVM_WALLET_DRIVER_REQUIRED",
        "VERIFIED_REGISTERED_DEVICE_REQUIRED",
        "VERIFIED_SOLANA_DRIVER_REQUIRED",
    };
    // I_Mortal public error catalog END
    internal static void RequireEnvelope(JsonElement root,string expectedId)
    {
        if(root.ValueKind!=JsonValueKind.Object||root.GetProperty("channel").GetString()!="imortal.trading.v1"||
           root.GetProperty("id").GetString()!=expectedId)throw new InvalidOperationException();
        var kind=root.GetProperty("ok").ValueKind;
        if(kind!=JsonValueKind.True&&kind!=JsonValueKind.False)throw new InvalidOperationException();
        var allowed=kind==JsonValueKind.True?new[]{"channel","id","ok","result"}:new[]{"channel","id","ok","error"};
        if(root.EnumerateObject().Any(p=>!allowed.Contains(p.Name)))throw new InvalidOperationException();
        if(kind==JsonValueKind.False)
        {
            var error=root.GetProperty("error");
            var code=error.ValueKind==JsonValueKind.String?error.GetString():null;
            if(root.EnumerateObject().Count()!=4||code is null||code.Length<1||code.Length>128||
               !System.Text.RegularExpressions.Regex.IsMatch(code,@"\A[A-Z][A-Z0-9_]*\z")||!PublicErrorCodes.Contains(code))throw new InvalidOperationException();
        }
    }
    private static readonly HashSet<string> SecretFields = new(StringComparer.Ordinal) {
        "privatekey","encryptedprivatekey","walletprivatekey","signingprivatekey","secretkey","seed",
        "encryptedseed","seedphrase","recoveryphrase","mnemonic","apikey","apisecret","clientsecret",
        "password","smtppassword","accesstoken","refreshtoken","credentials","privatekeypem","apitoken","authtoken","bearertoken","idtoken","sessiontoken","tradingsession","passphrase","privatekeyder","ownerprivatekey","ownerkey","signerhandle","signingkey","databaseurl","connectionstring","applicationcredentials","env","environment","environmentvariables","processenv","dotenv","googleapplicationcredentials" ,"dkgroundpackage","encryptedkey","encryptedkeyblob","keybackup","keyblob","keyciphertext","keyfragment","keymaterial","keyshare","noncepair","partialsignature","presignature","presignaturesecret","privatekeyblob","privatekeyshare","privatescalar","sealedkey","secretfragment","secretnonce","secretshare","secretsharebytes","sharefragment","signatureshare","signingkeyshare","signingnonce","taskkeyshare","thresholdkeyshare","thresholdshare","wrappedkey","wrappedkeyblob"};
    private static readonly System.Text.RegularExpressions.Regex SecretSuffix = new(
        @"(?:password|passphrase|passcode|otp|totp|verificationcode|recoverycode|privatekey|privatekeypem|privatekeyder|apikey|apisecret|apitoken|authtoken|bearertoken|idtoken|secret|signingkey|accesskey|accesskeyid|secretaccesskey|accesstoken|refreshtoken|sessiontoken|tradingsession|credentials|cookie|signerhandle|deviceproof|attestationproof|sessionproof|connectionstring|databaseurl|keyshare|thresholdshare|secretshare|sharefragment|keyfragment|secretfragment|privatescalar|partialsignature|signatureshare|secretnonce|signingnonce|noncepair|presignature|presignaturesecret|dkgroundpackage|policy|policies|policycontent|policycontents|policybody|policydocument|policyrules|policydecisiontrace|policyartifact|policybundle|policyfile|policysource|policyconfig|policysnapshot)$", System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly System.Text.RegularExpressions.Regex PrivatePem = new(
        @"-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly System.Text.RegularExpressions.Regex TradingSession = new(
        "trade_[a-f0-9]{64}", System.Text.RegularExpressions.RegexOptions.IgnoreCase|System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    internal static void RequirePublic(JsonElement root)
    {
        var pending = new Stack<(JsonElement Value,int Depth)>(); pending.Push((root,0));
        int nodes=0, textBytes=0;
        while(pending.TryPop(out var next))
        {
            if(++nodes>20000 || next.Depth>32) throw new InvalidOperationException("NATIVE_PUBLIC_REPLY_REQUIRED");
            switch(next.Value.ValueKind)
            {
                case JsonValueKind.Object:
                    foreach(var property in next.Value.EnumerateObject())
                    {
                        var normalized=new string(property.Name.Normalize(NormalizationForm.FormKC).ToLowerInvariant().Where(c=>c is >= 'a' and <= 'z' or >= '0' and <= '9').ToArray());
                        if(SecretFields.Contains(normalized) || SecretSuffix.IsMatch(normalized)) throw new InvalidOperationException("NATIVE_PUBLIC_REPLY_REQUIRED");
                        textBytes+=Encoding.UTF8.GetByteCount(property.Name); pending.Push((property.Value,next.Depth+1));
                    }
                    break;
                case JsonValueKind.Array:
                    if(next.Value.GetArrayLength()>20000) throw new InvalidOperationException("NATIVE_PUBLIC_REPLY_REQUIRED");
                    foreach(var child in next.Value.EnumerateArray()) pending.Push((child,next.Depth+1));
                    break;
                case JsonValueKind.String:
                    var text=next.Value.GetString()!; textBytes+=Encoding.UTF8.GetByteCount(text);
                    if(PrivatePem.IsMatch(text)||TradingSession.IsMatch(text)) throw new InvalidOperationException("NATIVE_PUBLIC_REPLY_REQUIRED");
                    break;
                case JsonValueKind.Number:
                    if(!double.IsFinite(next.Value.GetDouble())) throw new InvalidOperationException("NATIVE_PUBLIC_REPLY_REQUIRED");
                    break;
                case JsonValueKind.True: case JsonValueKind.False: case JsonValueKind.Null: break;
                default: throw new InvalidOperationException("NATIVE_PUBLIC_REPLY_REQUIRED");
            }
            if(textBytes>262000) throw new InvalidOperationException("NATIVE_PUBLIC_REPLY_REQUIRED");
        }
    }
}
