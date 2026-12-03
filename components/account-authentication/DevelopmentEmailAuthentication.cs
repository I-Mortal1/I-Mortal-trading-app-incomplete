using System.Globalization;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;

namespace IMortal.AccountAuthentication;

public interface IVerificationEmailSender
{
    // Implement with the application's email provider. Never log the code.
    Task SendAsync(string email, string code, CancellationToken cancellationToken);
}

public sealed record ActiveAccountIdentity(string AccountId,DateTimeOffset ExpiresAt);
public sealed record AccountSession(string AccountId, string RefreshToken, DateTimeOffset ExpiresAt, string DisplayName = "")
{
    public override string ToString()=>"I_Mortal AccountSession [redacted]";
}

/// <summary>
/// Executable development component, using volatile storage and PBKDF2.
/// Not a production implementation of the frozen Argon2id/storage policies.
/// This service issues account credentials only, never TrustBroker authority.
/// </summary>
public sealed class DevelopmentEmailAuthentication
{
    private sealed class Account(string id, byte[] salt, byte[] hash)
    {
        public string Id = id;
        public string DisplayName = "";
        public RecordedTradeFeeConsent? TradeFeeConsent;
        public RecordedRegistrationRiskConsent? RiskConsent;
        public byte[] Salt = salt;
        public byte[] Hash = hash;
        public bool Verified;
        public byte[]? CodeDigest;
        public DateTimeOffset CodeIssued, CodeExpiry, LastSend;
        public long CodeStartedTick;
        public int CodeAttempts, Sends, LoginAttempts;
        public DateTimeOffset SendWindow, LoginWindow;
    }

    private sealed record Session(string Email, string Family, DateTimeOffset Expiry,
        DateTimeOffset IssuedAt, long StartedTick, bool Consumed)
    {
        public override string ToString()=>"I_Mortal AccountSessionState [redacted]";
    }
    private readonly object gate = new();
    // Shared by registration and login, including unknown-account work. Do not
    // hold the account lock or queue unbounded password derivations on overload.
    // Development-instance bound only; production requires admitted tenant and
    // global capacity controls with its separately qualified password service.
    private readonly SemaphoreSlim passwordCapacity = new(4, 4);
    private int verifiedAccounts;
    private readonly Dictionary<string, Account> accounts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (string Email, Account Account)> accountsById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> familyTokens = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Session> sessions = new(StringComparer.Ordinal);
    private readonly byte[] codeKey = RandomNumberGenerator.GetBytes(32);
    private readonly IVerificationEmailSender sender;
    private readonly TimeProvider clock;
    private readonly IRegistrationDeviceSecurity deviceSecurity;
    private readonly byte[] dummySalt = RandomNumberGenerator.GetBytes(16);
    private static readonly TimeSpan SessionLifetime = TimeSpan.FromDays(7);

    public DevelopmentEmailAuthentication(IVerificationEmailSender sender, TimeProvider? clock = null,
        IRegistrationDeviceSecurity? deviceSecurity = null)
    {
        this.sender = sender ?? throw new ArgumentNullException(nameof(sender));
        this.clock = clock ?? TimeProvider.System;
        this.deviceSecurity = deviceSecurity ?? new UnavailableRegistrationDeviceSecurity();
    }

    // Aggregate development counters only; no account identities are exposed.
    public (int Registered, int Verified) RegistrationCounts()
    {
        lock (gate) return (accounts.Count, verifiedAccounts);
    }

    // Generic response: callers must not reveal whether the email already exists.
    public async Task RegisterAsync(string email, string password, CancellationToken cancellationToken = default, string? displayName = null, TradeFeeConsent? feeConsent = null, RegistrationRiskConsent? riskConsent = null)
    {
        // Do not hash/store passwords, create accounts or send verification codes
        // until the independently provisioned device enrollment boundary succeeds.
        cancellationToken.ThrowIfCancellationRequested();
        await deviceSecurity.RequireEnrollmentAsync(cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        PlatformTradeFeePolicy.Require(feeConsent);
        RegistrationRiskPolicy.Require(riskConsent);
        email = NormalizeEmail(email);
        var name = displayName?.Trim() ?? "";
        if (name.Length > 80 || name.Any(char.IsControl) || (displayName is not null && name.Length == 0))
            throw new ArgumentException("Enter a name of 1 to 80 characters.");
        ValidatePassword(password);
        cancellationToken.ThrowIfCancellationRequested();
        var salt = RandomNumberGenerator.GetBytes(16);
        byte[]? hash = null;
        var retained = false;
        try
        {
            hash = HashPassword(password, salt);
            lock (gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (accounts.ContainsKey(email)) return;
                var created = new Account(Guid.NewGuid().ToString("N"), salt, hash) { DisplayName = name, TradeFeeConsent = new(PlatformTradeFeePolicy.Version, PlatformTradeFeePolicy.PolicyDigest, clock.GetUtcNow()), RiskConsent = new(RegistrationRiskPolicy.Version, RegistrationRiskPolicy.PolicyDigest, clock.GetUtcNow()) };
                accounts.Add(email, created);
                retained = true; // The account now owns these buffers.
                accountsById.Add(created.Id, (email, created));
            }
        }
        finally
        {
            if (!retained)
            {
                CryptographicOperations.ZeroMemory(salt);
                if (hash is not null) CryptographicOperations.ZeroMemory(hash);
            }
        }
        await ResendVerificationAsync(email, cancellationToken);
    }

    public async Task ResendVerificationAsync(string email, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        email = NormalizeEmail(email);
        string code;
        byte[] digest;
        lock (gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = clock.GetUtcNow();
            if (!accounts.TryGetValue(email, out var account) || account.Verified) return;
            if (now - account.LastSend < TimeSpan.FromSeconds(60)) return;
            if (now - account.SendWindow >= TimeSpan.FromHours(1))
            {
                account.SendWindow = now;
                account.Sends = 0;
            }
            if (account.Sends >= 5) return;
            var startedTick = clock.GetTimestamp();
            code = RandomNumberGenerator.GetInt32(100_000_000).ToString("D8", CultureInfo.InvariantCulture);
            account.CodeIssued = now;
            account.CodeStartedTick = startedTick;
            account.CodeExpiry = now.AddMinutes(15);
            digest = CodeDigest(account.Id, email, code, account.CodeExpiry);
            account.CodeDigest = digest;
            account.CodeAttempts = 0;
            account.LastSend = now;
            account.Sends++;
        }
        try
        {
            // If cancelled after preparation, invalidate only this pending code.
            // Never claim cancellation reverses delivery already in progress.
            cancellationToken.ThrowIfCancellationRequested();
            await sender.SendAsync(email, code, cancellationToken);
        }
        catch
        {
            lock (gate)
            {
                if (accounts.TryGetValue(email, out var account) && ReferenceEquals(account.CodeDigest, digest))
                    account.CodeDigest = null;
            }
            throw;
        }
    }

    public bool VerifyEmail(string email, string code)
    {
        email = NormalizeEmail(email);
        lock (gate)
        {
            if (!accounts.TryGetValue(email, out var account) || account.Verified || account.CodeDigest is null)
                return false;
            if (!VerificationWindowCurrent(account) || ++account.CodeAttempts > 5)
            {
                account.CodeDigest = null;
                return false;
            }
            var valid = code is { Length: 8 } && code.All(c => c is >= '0' and <= '9') &&
                CryptographicOperations.FixedTimeEquals(account.CodeDigest,
                    CodeDigest(account.Id, email, code, account.CodeExpiry));
            if (!valid)
            {
                if (account.CodeAttempts >= 5) account.CodeDigest = null;
                return false;
            }
            // Recheck at the account-state effect boundary after digest work.
            if (!VerificationWindowCurrent(account))
            {
                account.CodeDigest = null;
                return false;
            }
            account.CodeDigest = null;
            account.Verified = true;
            verifiedAccounts++;
            return true;
        }
    }

    private bool VerificationWindowCurrent(Account account)
    {
        try
        {
            var now = clock.GetUtcNow();
            var elapsed = clock.GetElapsedTime(account.CodeStartedTick);
            return now >= account.CodeIssued && now < account.CodeExpiry
                && elapsed >= TimeSpan.Zero && elapsed < TimeSpan.FromMinutes(15);
        }
        catch { return false; } // Clock uncertainty never extends code validity.
    }

    public RecordedTradeFeeConsent? FeeConsentForAccount(string accountId)
    {
        lock (gate)
        {
            return accountsById.TryGetValue(accountId, out var entry) && entry.Account.Verified
                ? entry.Account.TradeFeeConsent : null;
        }
    }

    public RecordedRegistrationRiskConsent? RiskConsentForAccount(string accountId)
    {
        lock (gate)
        {
            return accountsById.TryGetValue(accountId, out var entry) && entry.Account.Verified
                ? entry.Account.RiskConsent : null;
        }
    }

    public void UpdateDisplayName(string accountId, string displayName)
    {
        var name = displayName?.Trim();
        if (string.IsNullOrWhiteSpace(name) || name.Length > 80 || name.Any(char.IsControl)) throw new ArgumentException("Invalid display name.");
        lock (gate)
        {
            if (!accountsById.TryGetValue(accountId, out var entry)) throw new KeyNotFoundException();
            entry.Account.DisplayName = name;
        }
    }

    public AccountSession? Login(string email, string password)
    {
        DeviceBoundAccountAdmission.RequireAccepted();
        email = NormalizeEmail(email);
        if (password is null || password.Length > 1024) return null;
        Account? candidate;
        lock (gate)
        {
            accounts.TryGetValue(email, out candidate);
            if (candidate is not null)
            {
                var now = clock.GetUtcNow();
                if (now - candidate.LoginWindow >= TimeSpan.FromMinutes(15))
                {
                    candidate.LoginWindow = now;
                    candidate.LoginAttempts = 0;
                }
                // Reserve the attempt under the lock before the expensive work.
                if (++candidate.LoginAttempts > 10) return null;
            }
        }
        // PBKDF2 must not hold the global account/session lock. An unrelated
        // login (including an unknown email) cannot block refresh or logout.
        var computed = HashPassword(password, candidate?.Salt ?? dummySalt);
        try
        {
            lock (gate)
            {
                if (candidate is null || !accounts.TryGetValue(email, out var current)
                    || !ReferenceEquals(candidate, current) || !current.Verified
                    || !CryptographicOperations.FixedTimeEquals(computed, current.Hash)) return null;
                current.LoginAttempts = 0;
                return IssueSession(email, Guid.NewGuid().ToString("N"), clock.GetUtcNow().Add(SessionLifetime));
            }
        }
        finally { CryptographicOperations.ZeroMemory(computed); }
    }

    // Native apps retrieve this opaque credential through Face ID/BiometricPrompt.
    // A biometric success flag supplied by a client is never accepted here.
    public AccountSession? Refresh(string refreshToken)
    {
        DeviceBoundAccountAdmission.RequireAccepted();
        if (refreshToken is not { Length: 64 }) return null;
        lock (gate)
        {
            var digest = TokenDigest(refreshToken);
            if (!sessions.TryGetValue(digest, out var session)) return null;
            if (session.Consumed || !SessionWindowCurrent(session))
            {
                RevokeFamily(session.Family);
                return null;
            }
            sessions[digest] = session with { Consumed = true };
            return IssueSession(session.Email, session.Family, session.Expiry, session);
        }
    }

    // Server-only introspection for native challenge/complete requests. Does not
    // rotate, extend or revive a consumed refresh credential.
    public ActiveAccountIdentity? AuthenticateCurrentSession(string refreshToken)
    {
        DeviceBoundAccountAdmission.RequireAccepted();
        if(refreshToken is not {Length:64})return null;
        lock(gate)
        {
            if(!sessions.TryGetValue(TokenDigest(refreshToken),out var session)||session.Consumed)return null;
            if(!SessionWindowCurrent(session)||!accounts.TryGetValue(session.Email,out var account)||!account.Verified)
            {RevokeFamily(session.Family);return null;}
            return new ActiveAccountIdentity(account.Id,session.Expiry);
        }
    }

    // Trusted server code only: identity is obtained from the authenticated
    // session, never from a browser-supplied email during third-party setup.
    public string? VerifiedEmailForAccount(string accountId)
    {
        lock (gate) return accountsById.TryGetValue(accountId, out var entry) && entry.Account.Verified ? entry.Email : null;
    }

    public void Logout(string refreshToken)
    {
        if (refreshToken is not { Length: 64 }) return;
        lock (gate)
            if (sessions.TryGetValue(TokenDigest(refreshToken), out var session)) RevokeFamily(session.Family);
    }

    private AccountSession? IssueSession(string email, string family, DateTimeOffset expiry, Session? previous = null)
    {
        DeviceBoundAccountAdmission.RequireAccepted();
        // Rotation retains the family's original time origin, never a new TTL.
        var issuedAt = previous?.IssuedAt ?? clock.GetUtcNow();
        var startedTick = previous?.StartedTick ?? clock.GetTimestamp();
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var digest = TokenDigest(token);
        var session = new Session(email, family, expiry, issuedAt, startedTick, false);
        if (!SessionWindowCurrent(session))
        { RevokeFamily(family); return null; }
        sessions.Add(digest, session);
        if (!familyTokens.TryGetValue(family, out var tokens)) familyTokens.Add(family, tokens = new(StringComparer.Ordinal));
        tokens.Add(digest);
        return new AccountSession(accounts[email].Id, token, expiry, accounts[email].DisplayName);
    }

    private bool SessionWindowCurrent(Session session)
    {
        try
        {
            var now = clock.GetUtcNow();
            var elapsed = clock.GetElapsedTime(session.StartedTick);
            return now >= session.IssuedAt && now < session.Expiry
                && session.Expiry > session.IssuedAt
                && session.Expiry - session.IssuedAt <= SessionLifetime
                && elapsed >= TimeSpan.Zero && elapsed < SessionLifetime;
        }
        catch { return false; }
    }

    private void RevokeFamily(string family)
    {
        if (!familyTokens.Remove(family, out var tokens)) return;
        foreach (var key in tokens) sessions.Remove(key);
    }

    private byte[] CodeDigest(string accountId, string email, string code, DateTimeOffset expiry) =>
        HMACSHA256.HashData(codeKey, Encoding.UTF8.GetBytes(
            $"IMORTAL:EMAIL-VERIFICATION:V1\0{accountId}\0{email}\0{expiry.UtcTicks}\0{code}"));

    private static string TokenDigest(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    private byte[] HashPassword(string password, byte[] salt)
    {
        if (!passwordCapacity.Wait(0))
            throw new InvalidOperationException("AUTHENTICATION_CAPACITY_UNAVAILABLE");
        try { return Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32); }
        finally { passwordCapacity.Release(); }
    }

    private static void ValidatePassword(string password)
    {
        if (password is null || password.Length is < 15 or > 1024)
            throw new ArgumentException("Password must contain between 15 and 1024 characters.", nameof(password));
    }

    private static string NormalizeEmail(string email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > 254 || email.Any(char.IsControl))
            throw new ArgumentException("Invalid email.", nameof(email));
        email = email.Trim();
        if (!MailAddress.TryCreate(email, out var address) || address.Address != email)
            throw new ArgumentException("Invalid email.", nameof(email));
        // Development policy: preserve local-part case; fold only the domain.
        var at = email.LastIndexOf('@');
        return email[..(at + 1)] + email[(at + 1)..].ToLowerInvariant();
    }
}
