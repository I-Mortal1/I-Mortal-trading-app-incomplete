using IMortal.NativeDeviceSession.Server;
using System.Net;
using System.Threading.RateLimiting;
using IMortal.AccountAuthentication;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;

// Refuse unsupported host modes before configuration/file watchers or operator
// credential files are opened. The post-builder check also catches CLI overrides.
const string developmentOnlyMessage="This authentication host uses volatile development storage and must not run in production.";
var requestedEnvironment=Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT")??Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")??Environments.Production;
if(!string.Equals(requestedEnvironment,Environments.Development,StringComparison.OrdinalIgnoreCase))
    throw new InvalidOperationException(developmentOnlyMessage);
// I_Mortal: legacy credential-file enrollment is not an accepted JIT channel.
// Inspect only the fixed selector presence; never open or print the chosen file.
if (Environment.GetEnvironmentVariable("IMORTAL_ONECLAW_CONFIG") is { Length: > 0 })
    IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
// I_Mortal: default providers can read private configuration during construction.
// No configuration-bearing host may start before independent admission.
var admittedAuthority = HostConfigurationAdmission.RequireAccepted();
var builder = WebApplication.CreateBuilder(args);
// I_Mortal: no default request/exception logging sink is accepted in this development host.
builder.Logging.ClearProviders();
builder.Services.AddHttpClient("dex-discovery", client => { client.Timeout = TimeSpan.FromSeconds(25); client.DefaultRequestHeaders.UserAgent.ParseAdd("IMortal-PublicDexDiscovery/1.0"); })
    .ConfigurePrimaryHttpMessageHandler(() => new UnavailableProtectedEgressHandler());
builder.Services.AddSingleton(provider => new DexMarketDiscovery(provider.GetRequiredService<IHttpClientFactory>().CreateClient("dex-discovery"), builder.Configuration,
    Path.Combine(builder.Environment.ContentRootPath, "wwwroot", "exchange-catalog.json")));
if(!builder.Environment.IsDevelopment())throw new InvalidOperationException(developmentOnlyMessage);
// Legacy operator-file credential loading is denied before builder creation.
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 8192);

string Required(string name) => builder.Configuration[name] is { Length: > 0 } value
    ? value : throw new InvalidOperationException($"Missing configuration: {name}");

builder.Services.AddSingleton<IVerificationEmailSender>(_ => {
    IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
    return new SmtpVerificationEmailSender(
        Required("Smtp:Host"), int.Parse(Required("Smtp:Port")), Required("Smtp:From"),
        new NetworkCredential(Required("Smtp:Username"), Required("Smtp:Password")));
});
builder.Services.AddSingleton<DevelopmentEmailAuthentication>();
builder.Services.AddSingleton<IRegistrationDeviceSecurity, UnavailableRegistrationDeviceSecurity>();
builder.Services.AddSingleton<BrowserSessions>();
builder.Services.AddHttpClient("oneclaw-platform", client => client.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new UnavailableProtectedEgressHandler());
builder.Services.AddSingleton(provider => {
    var config = builder.Configuration.GetSection("OneClaw");
    if (!config.GetValue<bool>("Enabled")) return new OneClawStorage(null);
    IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
    var root = Path.GetFullPath(Required("OneClaw:StoragePath"));
    var webroot = Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, "wwwroot"));
    if (Path.GetRelativePath(webroot, root) is var relative && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar))
        throw new InvalidOperationException("1Claw storage must be outside wwwroot.");
    var key = Convert.FromBase64String(Required("OneClaw:StorageKey"));
    try { return new OneClawStorage(new OneClawConnections(provider.GetRequiredService<IHttpClientFactory>().CreateClient("oneclaw-platform"),
        Required("OneClaw:PlatformKey"), Required("OneClaw:AppId"), Required("OneClaw:TemplateId"), Required("OneClaw:AppSlug"),
        Required("OneClaw:ReturnUrl"), root, key)); }
    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(key); }
});
// No issuer key or verified registry is fabricated in this development host.
builder.Services.AddSingleton<IRegisteredNativeDevices,UnavailableRegisteredNativeDevices>();
builder.Services.AddSingleton<INativeSessionIssuerSigner,UnavailableNativeSessionIssuerSigner>();
// Development remains explicitly process-local. The measured production host
// must inject the protected PostgreSQL store and real independent providers.
builder.Services.AddSingleton<INativeChallengeStore,InMemoryNativeChallengeStore>();
builder.Services.AddSingleton(provider=>new NativeDeviceSessionIssuer(token=>{
    var account=provider.GetRequiredService<DevelopmentEmailAuthentication>().AuthenticateCurrentSession(token);
    return account is null?null:new NativeLoginIdentity(account.AccountId,account.ExpiresAt);
},provider.GetRequiredService<IRegisteredNativeDevices>(),provider.GetRequiredService<INativeSessionIssuerSigner>(),builder.Configuration["NativeTrading:Audience"],provider.GetRequiredService<INativeChallengeStore>(),null));
builder.Services.AddHttpClient("public-market", client => { client.Timeout = TimeSpan.FromSeconds(12); client.DefaultRequestHeaders.UserAgent.ParseAdd("IMortal-MarketFeed/1.0"); })
    .ConfigurePrimaryHttpMessageHandler(() => new UnavailableProtectedEgressHandler());
builder.Services.AddSingleton(provider => {
    if (builder.Configuration.GetSection("Market").GetChildren().Any(child => child.Key is "CoinGeckoProApiKey" or "CoinMarketCapApiKey" or "CoinGeckoDemoApiKey"))
        IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
    return new MarketFeed(provider.GetRequiredService<IHttpClientFactory>().CreateClient("public-market"));
});
// This host is development-only and volatile; do not write key material to disk.
builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-Token";
    options.Cookie.Name = "__Host-Imortal.Csrf";
    options.Cookie.Path = "/";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
});
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    // Interactive search has its own bounded budget; background feed pagination
    // and detail prefetch must not consume a user's ability to type a query.
    options.AddPolicy("market-search", context => RateLimitPartition.GetFixedWindowLimiter(context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1), QueueLimit = 0, AutoReplenishment = true }));
    options.AddPolicy("market-quotes", context => RateLimitPartition.GetFixedWindowLimiter(context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1), QueueLimit = 0, AutoReplenishment = true }));
    options.AddPolicy("market", context => RateLimitPartition.GetFixedWindowLimiter(context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1), QueueLimit = 0, AutoReplenishment = true }));
    // Public counter polling must not consume the login/session request budget.
    options.AddPolicy("platform-statistics", context => RateLimitPartition.GetFixedWindowLimiter(context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new FixedWindowRateLimiterOptions { PermitLimit = 60, Window = TimeSpan.FromMinutes(1), QueueLimit = 0, AutoReplenishment = true }));
    options.AddPolicy("auth", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 20,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true
        }));
});

builder.Services.AddSingleton(new ExchangeConnections(Path.Combine(builder.Environment.ContentRootPath, "wwwroot", "exchange-catalog.json")));

builder.Services.AddSingleton(_ =>
{
    // I_Mortal: inspect configuration key names only, never a key value before admission.
    var configuredKeys = builder.Configuration.GetSection("Inference").GetChildren();
    if (!configuredKeys.Any(child => child.Key is "EncryptionKey" or "StoragePath")) return new InferenceStorage(null);
    IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
    var encodedKey = builder.Configuration["Inference:EncryptionKey"];
    var storagePath = builder.Configuration["Inference:StoragePath"];
    if (string.IsNullOrEmpty(encodedKey) && string.IsNullOrEmpty(storagePath)) return new InferenceStorage(null);
    if (string.IsNullOrEmpty(encodedKey) || string.IsNullOrEmpty(storagePath)) throw new InvalidOperationException("Inference encrypted storage requires a path and encryption key.");
    var root = Path.GetFullPath(storagePath);
    var publicRoot = Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, "wwwroot"));
    var relative = Path.GetRelativePath(publicRoot, root);
    if (relative == "." || (!relative.StartsWith(".." + Path.DirectorySeparatorChar) && relative != ".." && !Path.IsPathRooted(relative))) throw new InvalidOperationException("Inference storage must be outside wwwroot.");
    var key = Convert.FromBase64String(encodedKey);
    try { return new InferenceStorage(new InferenceHoldings(root, key)); }
    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(key); }
});

builder.Services.AddSingleton(_ =>
{
    // I_Mortal: inspect configuration key names only, never a key value before admission.
    var configuredKeys = builder.Configuration.GetSection("Transactions").GetChildren();
    if (!configuredKeys.Any(child => child.Key is "EncryptionKey" or "StoragePath")) return new TransactionStorage(null);
    IMortal.NativeDeviceSession.NativeSessionJitGate.RequireAccepted();
    var encodedKey=builder.Configuration["Transactions:EncryptionKey"];
    var storagePath=builder.Configuration["Transactions:StoragePath"];
    if(string.IsNullOrEmpty(encodedKey)&&string.IsNullOrEmpty(storagePath))return new TransactionStorage(null);
    if(string.IsNullOrEmpty(encodedKey)||string.IsNullOrEmpty(storagePath))throw new InvalidOperationException("Transaction storage requires a private path and encryption key.");
    var root=Path.GetFullPath(storagePath);var publicRoot=Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath,"wwwroot"));var relative=Path.GetRelativePath(publicRoot,root);
    if(relative=="."||(!relative.StartsWith(".."+Path.DirectorySeparatorChar)&&relative!=".."&&!Path.IsPathRooted(relative)))throw new InvalidOperationException("Transaction storage must be outside wwwroot.");
    var key=Convert.FromBase64String(encodedKey);
    try{return new TransactionStorage(new AccountTransactions(root,key));}finally{System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);}
});
var app = builder.Build();
_ = app.Services.GetRequiredService<OneClawStorage>();
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["Content-Security-Policy"] =
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
        "font-src 'self'; connect-src 'self'; media-src 'self' blob:; base-uri 'none'; form-action 'self'; " +
        "worker-src 'none'; frame-src 'none'; script-src-attr 'none'; frame-ancestors 'none'; object-src 'none'";
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()";
    if (!context.Request.IsHttps)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }
    if (context.Request.ContentLength > 8192)
    {
        context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
        return;
    }
    // Native clients have no Origin header. Browsers cannot use a foreign origin
    // to call either the native credential API or the browser cookie API.
    var origin = context.Request.Headers.Origin;
    var fetchSite = context.Request.Headers["Sec-Fetch-Site"];
    if (!string.Equals(context.Request.Host.Value, admittedAuthority, StringComparison.OrdinalIgnoreCase) ||
        origin.Count > 1 ||
        (origin.Count == 1 && !string.Equals(origin[0], $"https://{admittedAuthority}", StringComparison.Ordinal)) ||
        fetchSite.Count > 1 ||
        (fetchSite.Count == 1 && fetchSite[0] is not ("same-origin" or "same-site" or "none")))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }
    if (context.Request.Path.StartsWithSegments("/auth/web") && HttpMethods.IsPost(context.Request.Method))
    {
        if (origin.Count != 1)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        try { await context.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(context); }
        catch (AntiforgeryValidationException)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
    }
    try { await next(); }
    catch (Exception) when (context.Response.HasStarted) { context.Abort(); }
    catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested) { context.Abort(); }
    catch (DeviceBoundAccountUnavailableException)
    {
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        await context.Response.WriteAsJsonAsync(new { code = "DEVICE_BOUND_ACCOUNT_UNAVAILABLE" });
    }
    catch (DeviceEnrollmentUnavailableException)
    {
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        await context.Response.WriteAsJsonAsync(new { code = "DEVICE_ENROLLMENT_UNAVAILABLE" });
    }
    catch (BadHttpRequestException error) when (error.StatusCode is 400 or 413)
    { context.Response.StatusCode = error.StatusCode; }
    catch (ArgumentException) { context.Response.StatusCode = StatusCodes.Status400BadRequest; }
    catch (Exception) { context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable; }
});
app.UseRateLimiter();
app.UseDefaultFiles();
app.MapScalingApprovalEndpoints();
app.UseStaticFiles();
// Development-only aggregate counters. No profit is invented from fill counts.
app.MapGet("/platform/statistics", (HttpContext context, DevelopmentEmailAuthentication service) =>
{
    context.Response.Headers.CacheControl = "no-store";
    var counts = service.RegistrationCounts();
    return Results.Ok(new {
        scope = "development-process-only", registeredUsers = counts.Registered,
        verifiedUsers = counts.Verified, totalAgentNetProfitUsd = (decimal?)null,
        profitStatus = "Verified aggregate agent profit ledger not connected",
        lifetimeRegistrationCountVerified = false, productionReady = false
    });
}).RequireRateLimiting("platform-statistics");
var auth = app.MapGroup("/auth").RequireRateLimiting("auth");
auth.MapGet("/fee-policy", () => Results.Ok(new { version = PlatformTradeFeePolicy.Version, policyDigest = PlatformTradeFeePolicy.PolicyDigest, text = PlatformTradeFeePolicy.Text, grossUnits = "50000", chainId = 8453, asset = "USDC", collectionEnabled = false }));
auth.MapGet("/risk-policy", () => Results.Ok(new { version = RegistrationRiskPolicy.Version, policyDigest = RegistrationRiskPolicy.PolicyDigest, text = RegistrationRiskPolicy.Text }));
auth.MapPost("/register", async (RegistrationCredentials request, DevelopmentEmailAuthentication service, CancellationToken ct) =>
{
    await service.RegisterAsync(request.Email, request.Password, ct, request.DisplayName, request.FeeConsent, request.RiskConsent);
    return Results.Accepted(value: new { message = "If eligible, a verification email has been sent." });
});
auth.MapPost("/resend", async (EmailRequest request, DevelopmentEmailAuthentication service, CancellationToken ct) =>
{
    await service.ResendVerificationAsync(request.Email, ct);
    return Results.Accepted(value: new { message = "If eligible, a verification email has been sent." });
});
auth.MapPost("/verify", (Verification request, DevelopmentEmailAuthentication service) =>
    service.VerifyEmail(request.Email, request.Code) ? Results.NoContent() : Results.Unauthorized());
auth.MapPost("/login", (Credentials request, DevelopmentEmailAuthentication service) =>
    service.Login(request.Email, request.Password) is { } session ? Results.Ok(session) : Results.Unauthorized());
auth.MapPost("/refresh", (RefreshRequest request, DevelopmentEmailAuthentication service) =>
    service.Refresh(request.RefreshToken) is { } session ? Results.Ok(session) : Results.Unauthorized());
auth.MapPost("/logout", (RefreshRequest request, DevelopmentEmailAuthentication service) =>
{
    service.Logout(request.RefreshToken);
    return Results.NoContent();
});

const string BrowserCookie = "__Host-Imortal.Session";
CookieOptions BrowserCookieOptions() => new()
{
    HttpOnly = true,
    Secure = true,
    SameSite = SameSiteMode.Strict,
    Path = "/",
    IsEssential = true
};

// I_Mortal legacy wallet-owner login is retired independently of JIT acceptance.
// No body/credential/provider binding occurs on these retired routes. V2 is an
// explicit unavailable boundary until its independent issuer is accepted; never
// silently retry V1 or promote a public enrollment/snapshot review to a session.
IResult NativeAuthenticationUnavailable(HttpContext context)
{
    context.Response.Headers.CacheControl = "no-store";
    return Results.Json(new { code = "ROLE_SEPARATED_DEVICE_AUTH_REQUIRED",
        protocol = "imortal-native-authentication-v2", available = false,
        sessionIssued = false, canTransact = false }, statusCode: StatusCodes.Status503ServiceUnavailable);
}
auth.MapPost("/native/device-session/challenge", (HttpContext context) => NativeAuthenticationUnavailable(context));
auth.MapPost("/native/device-session/complete", (HttpContext context) => NativeAuthenticationUnavailable(context));
auth.MapGet("/native/v2/status", (HttpContext context) =>
{
    context.Response.Headers.CacheControl = "no-store";
    return Results.Ok(new { protocol = "imortal-native-authentication-v2", available = false,
        code = "ROLE_SEPARATED_DEVICE_AUTH_REQUIRED", sessionIssued = false, canTransact = false,
        legacyFallbackAllowed = false });
});
auth.MapPost("/native/v2/challenge", (HttpContext context) => NativeAuthenticationUnavailable(context));
auth.MapPost("/native/v2/complete", (HttpContext context) => NativeAuthenticationUnavailable(context));

var web = auth.MapGroup("/web");
// Source provides the enrollment contract, but no trusted challenge authority,
// two-device proof verifier or durable single-use enrollment store yet.
web.MapGet("/devices/qr/status", () => Results.Ok(new
{
    available = false, operation = "USER_DEVICE_ENROLLMENT",
    code = "DEVICE_ENROLLMENT_UNAVAILABLE"
}));
web.MapPost("/devices/qr/challenge", () => Results.Json(
    new { code = "DEVICE_ENROLLMENT_UNAVAILABLE" }, statusCode: StatusCodes.Status503ServiceUnavailable));
web.MapPost("/devices/qr/inspect", () => Results.Json(
    new { code = "DEVICE_ENROLLMENT_UNAVAILABLE" }, statusCode: StatusCodes.Status503ServiceUnavailable));
// Public capability metadata only, never account recovery state or proof.
// Native identity, QR invitations and finality adapters are not composed here.
web.MapGet("/recovery/status", () => Results.Ok(new
{
    protocol = "imortal-recovery-ui-v1", available = false,
    nativeDeviceLoginAvailable = false, accountRecoveryAvailable = false,
    walletRecoveryAvailable = false, onchainGuardianVerified = false,
    code = "RECOVERY_TRANSPORT_UNAVAILABLE"
}));
web.MapGet("/csrf", (HttpContext context, IAntiforgery antiforgery) =>
    Results.Ok(new { token = antiforgery.GetAndStoreTokens(context).RequestToken }));
web.MapPost("/login", (Credentials request, HttpContext context,
    DevelopmentEmailAuthentication service, BrowserSessions browser) =>
{
    var account = service.Login(request.Email, request.Password);
    if (account is null) return Results.Unauthorized();
    browser.Logout(context.Request.Cookies[BrowserCookie]);
    context.Response.Cookies.Append(BrowserCookie, browser.Create(account), BrowserCookieOptions());
    return Results.Ok(new BrowserAccount(account.AccountId, account.ExpiresAt, account.DisplayName));
});
web.MapPost("/session", (HttpContext context, BrowserSessions browser) =>
{
    var account = browser.Authenticate(context.Request.Cookies[BrowserCookie]);
    if (account is not null) return Results.Ok(account);
    context.Response.Cookies.Delete(BrowserCookie, BrowserCookieOptions());
    return Results.Unauthorized();
});
web.MapPost("/logout", (HttpContext context, BrowserSessions browser) =>
{
    browser.Logout(context.Request.Cookies[BrowserCookie]);
    context.Response.Cookies.Delete(BrowserCookie, BrowserCookieOptions());
    return Results.NoContent();
});
web.MapPost("/wallet", (HttpContext context, BrowserSessions browser) =>
{
    var account = browser.Authenticate(context.Request.Cookies[BrowserCookie]);
    if (account is null) return Results.Unauthorized();
    return Results.Ok(new
    {
        status = "provisioning-unavailable",
        displayName = account.DisplayName,
        address = (string?)null,
        deviceEnrollmentVerified = false,
        canReceive = false,
        canTransact = false,
        message = "Wallet setup is pending. Verified hardware enrollment and blockchain provisioning are not configured."
    });
});
// Authenticated + existing same-origin/CSRF middleware. Prices never authorize execution.
web.MapPost("/wallet/quote", (HttpContext context, BrowserSessions browser) =>
{
    if(browser.Authenticate(context.Request.Cookies[BrowserCookie]) is null)return Results.Unauthorized();
    context.Response.Headers.CacheControl="no-store";
    // Provider egress stays unavailable until an attested quote transport is enrolled.
    return Results.Json(new{code="UNISWAP_QUOTE_UNAVAILABLE",message="A verified route estimate is unavailable. No transaction was sent."},statusCode:503);
});
web.MapPost("/transactions", (TransactionHistoryRequest request, HttpContext context, BrowserSessions browser, TransactionStorage storage) =>
{
    var account=browser.Authenticate(context.Request.Cookies[BrowserCookie]);if(account is null)return Results.Unauthorized();
    if(request.Page<1||request.Page>1000||(request.Type!="all"&&!AccountTransactions.Types.Contains(request.Type)))return Results.BadRequest(new{message="Invalid transaction filter."});
    return Results.Ok(storage.Store?.Read(account.AccountId,request)??new TransactionHistory([],request.Page,false,false,"Transaction storage and execution reconciliation are not configured. No transactions have been recorded."));
});
web.MapPost("/exchanges/prepare", (ExchangeSetupRequest request, HttpContext context,
    BrowserSessions browser, ExchangeConnections connections) =>
{
    if (browser.Authenticate(context.Request.Cookies[BrowserCookie]) is null) return Results.Unauthorized();
    var plan = connections.Prepare(request);
    return plan is null ? Results.BadRequest(new { code = "UNKNOWN_EXCHANGE_OR_NETWORK" }) : Results.Ok(plan);
});
web.MapPost("/exchanges/connect", (ExchangeSetupRequest request, HttpContext context,
    BrowserSessions browser, ExchangeConnections connections) =>
{
    if (browser.Authenticate(context.Request.Cookies[BrowserCookie]) is null) return Results.Unauthorized();
    if (connections.Prepare(request) is null) return Results.BadRequest(new { code = "UNKNOWN_EXCHANGE_OR_NETWORK" });
    // Account sessions and QR selections are not verified device/vault grants.
    // Never issue a connected state until a trusted adapter verifies all prerequisites.
    return Results.Json(new { code = "EXCHANGE_CONNECTION_UNAVAILABLE", connected = false,
        canTrade = false, message = "Verified device enrollment, provider credentials and trading authorization are not configured." },
        statusCode: StatusCodes.Status503ServiceUnavailable);
});
web.MapPost("/agent/status", async (HttpContext context, BrowserSessions browser, OneClawStorage storage, CancellationToken ct) =>
{
    var account = browser.Authenticate(context.Request.Cookies[BrowserCookie]);
    if (account is null) return Results.Unauthorized();
    try { return Results.Ok(storage.Connections is null ? OneClawConnections.Unavailable : await storage.Connections.Status(account.AccountId, ct)); }
    catch (OneClawFailure) { return Results.Json(new { code = "ONECLAW_STORAGE_UNAVAILABLE", available = false, connected = false, canTrade = false }, statusCode: 503); }
});
web.MapPost("/agent/connect", async (OneClawConnectRequest request, HttpContext context, BrowserSessions browser,
    DevelopmentEmailAuthentication authentication, OneClawStorage storage, CancellationToken ct) =>
{
    var account = browser.Authenticate(context.Request.Cookies[BrowserCookie]);
    if (account is null) return Results.Unauthorized();
    if (storage.Connections is null) return Results.Json(OneClawConnections.Unavailable, statusCode: 503);
    var email = authentication.VerifiedEmailForAccount(account.AccountId);
    if (email is null) return Results.Unauthorized();
    try { return Results.Ok(await storage.Connections.Connect(account.AccountId, email, request.Consent, ct)); }
    catch (OneClawFailure error) { return Results.Json(new {code = error.Message, connected = false, canTrade = false}, statusCode: error.Message == "ONECLAW_CONSENT_REQUIRED" ? 400 : 503); }
});
IResult InferenceAction(HttpContext context, BrowserSessions browser, InferenceStorage storage, Func<InferenceHoldings, string, object> operation)
{
    var account = browser.Authenticate(context.Request.Cookies[BrowserCookie]);
    if (account is null) return Results.Unauthorized();
    if (storage.Store is null) return Results.Json(new { code = "INFERENCE_STORAGE_UNAVAILABLE", message = "Encrypted inference storage is not configured." }, statusCode: 503);
    try { return Results.Ok(operation(storage.Store, account.AccountId)); }
    catch (ArgumentException) { return Results.BadRequest(new { code = "INVALID_INFERENCE_INPUT" }); }
    catch (KeyNotFoundException) { return Results.NotFound(new { code = "INFERENCE_NOT_FOUND" }); }
    catch (InvalidOperationException) { return Results.Conflict(new { code = "INFERENCE_STATE_CONFLICT" }); }
    catch (System.Security.Cryptography.CryptographicException) { return Results.Json(new { code = "INFERENCE_STORAGE_INTEGRITY_FAILURE" }, statusCode: 503); }
    catch (IOException) { return Results.Json(new { code = "INFERENCE_STORAGE_UNAVAILABLE" }, statusCode: 503); }
}
web.MapPost("/inference/account", (HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => store.Summary(id)));
web.MapPost("/inference/markets/configure", (InferenceMarketRequest request, HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => store.ConfigureMarkets(id, request)));
web.MapPost("/inference/services/create", (InferenceServiceRequest request, HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => store.CreateServiceDraft(id, request)));
web.MapPost("/inference/services/cancel", (InferenceServiceCancelRequest request, HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => { store.CancelServiceDraft(id, request); return new { cancelled = true }; }));
web.MapPost("/inference/register", (InferenceRegistration request, HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => store.Register(id, request)));
web.MapPost("/inference/read", (InferenceReadRequest request, HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => store.Read(id, request.HoldingId)));
web.MapPost("/inference/listings/create", (InferenceListingRequest request, HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => store.CreateListing(id, request)));
web.MapPost("/inference/listings/cancel", (InferenceCancelRequest request, HttpContext context, BrowserSessions browser, InferenceStorage storage) =>
    InferenceAction(context, browser, storage, (store, id) => { store.CancelListing(id, request); return new { cancelled = true }; }));
web.MapPost("/profile/label", (DisplayNameRequest request, HttpContext context, BrowserSessions browser, DevelopmentEmailAuthentication service) =>
{
    var account = browser.Authenticate(context.Request.Cookies[BrowserCookie]);
    if (account is null) return Results.Unauthorized();
    service.UpdateDisplayName(account.AccountId, request.DisplayName);
    return Results.Ok(new { displayName = request.DisplayName.Trim() });
});
web.MapPost("/performance", async (PerformanceRequest request, HttpContext context, BrowserSessions browser, TransactionStorage storage, MarketFeed feed, CancellationToken ct) =>
{
    var account=browser.Authenticate(context.Request.Cookies[BrowserCookie]);if(account is null)return Results.Unauthorized();
    if(request.Range is not ("1h" or "1d" or "1w" or "1m" or "1y" or "all"))return Results.BadRequest();
    if(storage.Store is null)return Results.Ok(new{displayName=account.DisplayName,range=request.Range,history=Array.Empty<object>(),metrics=(object?)null,message="Account performance is not available yet."});
    var now=DateTimeOffset.UtcNow;var positions=storage.Store.Positions(account.AccountId,[],now);
    var quotes=await PortfolioPrices(feed,positions,ct);
    if(browser.Authenticate(context.Request.Cookies[BrowserCookie])?.AccountId!=account.AccountId)return Results.Unauthorized();
    var state=storage.Store.Performance(account.AccountId,request.Range,quotes,DateTimeOffset.UtcNow);
    if(browser.Authenticate(context.Request.Cookies[BrowserCookie])?.AccountId!=account.AccountId)return Results.Unauthorized();
    return Results.Ok(new{displayName=account.DisplayName,range=request.Range,
        history=state.History.Select(v=>new{at=v.At.ToUnixTimeSeconds(),valueUsd=v.ValueUsd}),metrics=state.Metrics,
        periodPnlUsd=state.PeriodPnlUsd,periodReturnPercent=state.PeriodReturnPercent,message=state.Message});
});
web.MapPost("/account/delete", (DeleteAccountRequest request, HttpContext context, BrowserSessions browser) =>
{
    if (browser.Authenticate(context.Request.Cookies[BrowserCookie]) is null) return Results.Unauthorized();
    if (request.Confirmation != "DELETE") return Results.BadRequest();
    return Results.Json(new { code = "OWNER_DEVICE_CONFIRMATION_REQUIRED", message = "Verified owner-device deletion is not connected. No account or holdings have been deleted." }, statusCode: 503);
});
app.MapGet("/market/prices", async (string keys,MarketFeed feed,CancellationToken ct)=>{
    try{return Results.Ok(await feed.ListingPrices(keys.Split(','),ct));}catch(ArgumentException){return Results.BadRequest();}
}).RequireRateLimiting("market-quotes");
app.MapGet("/market/price", async (string network,string? address,string? symbol,string? key,MarketFeed feed,CancellationToken ct) => {
    try {var price=key is not null?await feed.RegisteredPrice(key,ct):await feed.Price(network,address??"",symbol??"",ct);if(price is not null&&key is not null&&(price.Network!=network||price.Address!=(address??"")||price.Symbol!=(symbol??"")))return Results.BadRequest();return price is null?Results.NotFound():Results.Ok(price);}
    catch(ArgumentException){return Results.BadRequest();}
}).RequireRateLimiting("market-quotes");
app.MapGet("/market/catalog",async(string network,int? page,MarketFeed feed,CancellationToken ct)=>Results.Ok(await feed.NetworkCatalog(network,page??1,ct))).RequireRateLimiting("market-search");
app.MapGet("/dex/markets", async (string exchangeId, string network, string? cursor, string? q, DexMarketDiscovery discovery, HttpContext context, CancellationToken ct) => {
    context.Response.Headers.CacheControl = "no-store";
    try { return Results.Ok(await discovery.Search(exchangeId,network,cursor,q,ct)); }
    catch (ArgumentException) { return Results.BadRequest(); }
}).RequireRateLimiting("market-search");
app.MapGet("/market/search/warm",(MarketFeed feed)=>{feed.WarmSearchIndex();return Results.Accepted();}).RequireRateLimiting("market-search");
app.MapGet("/market/search",async(string? network,string q,int? page,MarketFeed feed,CancellationToken ct)=>Results.Ok(await feed.QuickSearch(network??"all",q,page??1,ct))).RequireRateLimiting("market-search");
app.MapGet("/market/feed", async (string? network, string? source, int? page, string? q, MarketFeed feed, CancellationToken ct) => Results.Ok(await feed.Search(network ?? "all", source ?? "all", page ?? 1, q ?? "", ct))).RequireRateLimiting("market");
app.MapGet("/market/coins/{key}/stats",async(string key,MarketFeed feed,CancellationToken ct)=>{var stats=await feed.Statistics(key,ct);return stats is null?Results.NotFound():Results.Ok(stats);}).RequireRateLimiting("market");
app.MapGet("/market/coins/{key}/history",async(string key,string? range,MarketFeed feed,CancellationToken ct)=>{
    if(!new[]{"1h","1d","1w","1m","1y","all"}.Contains(range??"1d"))return Results.BadRequest();
    var history=await feed.History(key,range??"1d",ct);return history is null?Results.NotFound():Results.Ok(history);
}).RequireRateLimiting("market");
app.MapGet("/market/coins/{key}", async (string key,string? range,MarketFeed feed,CancellationToken ct) => {if(!new[]{"1h","1d","1w","1m","1y","all"}.Contains(range??"1d"))return Results.BadRequest();var detail=await feed.Coin(key,range??"1d",ct);return detail is null?Results.NotFound():Results.Ok(detail);}).RequireRateLimiting("market");
web.MapPost("/coin-position", async (CoinPositionRequest request,HttpContext context,BrowserSessions browser,MarketFeed feed,TransactionStorage storage,CancellationToken ct) => {
 var account=browser.Authenticate(context.Request.Cookies[BrowserCookie]);if(account is null)return Results.Unauthorized();if(!feed.HasCoin(request.Key))return Results.NotFound();
 var token=feed.PositionToken(request.Key);
 if(storage.Store is not null && token is not null){
  var identity=PortfolioAccounting.Identity(token.Network,token.Address==""?"native":token.Address);
  var positions=storage.Store.Positions(account.AccountId,[],DateTimeOffset.UtcNow);
  var selected=positions.Where(p=>PortfolioAccounting.Identity(p.Network,p.AssetRef)==identity).ToArray();
  var quotes=await PortfolioPrices(feed,selected,ct);
  if(browser.Authenticate(context.Request.Cookies[BrowserCookie])?.AccountId!=account.AccountId)return Results.Unauthorized();
  var position=storage.Store.Positions(account.AccountId,quotes,DateTimeOffset.UtcNow).SingleOrDefault(p=>PortfolioAccounting.Identity(p.Network,p.AssetRef)==identity);
  if(browser.Authenticate(context.Request.Cookies[BrowserCookie])?.AccountId!=account.AccountId)return Results.Unauthorized();
  if(position is not null)return Results.Ok(position);
 }
 return Results.Ok(new {balance=(decimal?)null,balanceUsd=(decimal?)null,averageCostUsd=(decimal?)null,entryPriceUsd=(decimal?)null,unrealisedUsd=(decimal?)null,unrealisedPercent=(decimal?)null,realizedUsd=(decimal?)null,realizedPercent=(decimal?)null,totalReturnUsd=(decimal?)null,message="Your token balance and purchase history are not available yet."});
});
app.MapGet("/market/networks", async (MarketFeed feed, CancellationToken ct) => Results.Ok(await feed.Networks(ct))).RequireRateLimiting("market");
app.MapGet("/market/icons/{key}", async (string key, MarketFeed feed,HttpContext context,CancellationToken ct) => {
    var image=await feed.Image(key,ct);if(image is null)return Results.NotFound();
    // Only validated public artwork is cacheable. Account data retains no-store.
    context.Response.Headers.CacheControl="public, max-age=21600";
    return Results.File(image.Bytes,image.ContentType);
});
if(builder.Configuration.GetValue("MarketData:WarmOnStartup",true))
    app.Lifetime.ApplicationStarted.Register(()=>app.Services.GetRequiredService<MarketFeed>().WarmSearchIndex());
app.Run();

static async Task<PositionPrice[]> PortfolioPrices(MarketFeed feed,PortfolioPosition[] positions,CancellationToken ct)
{
    using var budget=CancellationTokenSource.CreateLinkedTokenSource(ct);budget.CancelAfter(TimeSpan.FromMilliseconds(1500));
    using var concurrency=new SemaphoreSlim(4);
    var tasks=positions.Where(p=>p.Balance>0).Take(64).Select(async p=>{
        bool entered=false;
        try{await concurrency.WaitAsync(budget.Token);entered=true;
            var quote=await feed.Price(p.Network,p.AssetRef=="native"?"":p.AssetRef,p.Symbol,budget.Token);
            if(quote is null || PortfolioAccounting.Identity(quote.Network,quote.Address==""?"native":quote.Address)!=PortfolioAccounting.Identity(p.Network,p.AssetRef) ||
                p.AssetRef=="native" && !string.Equals(quote.Symbol,p.Symbol,StringComparison.OrdinalIgnoreCase))return null;
            return new PositionPrice(p.Network,p.AssetRef,quote.PriceUsd,quote.ObservedAt);
        }catch(Exception)when(!ct.IsCancellationRequested){return null;}
        finally{if(entered)concurrency.Release();}
    }).ToArray();
    return (await Task.WhenAll(tasks)).Where(p=>p is not null).Cast<PositionPrice>().ToArray();
}


record Credentials(string Email, string Password)
{
    public override string ToString()=>"I_Mortal Credentials [redacted]";
}
record EmailRequest(string Email)
{
    public override string ToString()=>"I_Mortal EmailRequest [redacted]";
}
record Verification(string Email, string Code)
{
    public override string ToString()=>"I_Mortal Verification [redacted]";
}
record RefreshRequest(string RefreshToken)
{
    public override string ToString()=>"I_Mortal RefreshRequest [redacted]";
}

record RegistrationCredentials(string Email, string Password, string? DisplayName = null, TradeFeeConsent? FeeConsent = null, RegistrationRiskConsent? RiskConsent = null)
{
    public override string ToString()=>"I_Mortal RegistrationCredentials [redacted]";
}

record DisplayNameRequest(string DisplayName)
{
    public override string ToString()=>"I_Mortal DisplayNameRequest [redacted]";
}
record PerformanceRequest(string Range);
record DeleteAccountRequest(string Confirmation)
{
    public override string ToString()=>"I_Mortal DeleteAccountRequest [redacted]";
}

record CoinPositionRequest(string Key);

[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
record NativeChallengeRequest(string DeviceId,string AgentId,string NativeNonce)
{
    public override string ToString()=>"I_Mortal NativeChallengeRequest [redacted]";
}
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
record NativeCompleteRequest(string ChallengeId,string SignatureBase64)
{
    public override string ToString()=>"I_Mortal NativeCompleteRequest [redacted]";
}
