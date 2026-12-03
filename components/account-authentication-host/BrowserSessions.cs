using System.Security.Cryptography;
using System.Text;
using IMortal.AccountAuthentication;

public sealed record BrowserAccount(string AccountId, DateTimeOffset ExpiresAt, string DisplayName = "")
{
    public override string ToString()=>"I_Mortal BrowserAccount [redacted]";
}

// Browser cookies identify server-side sessions. Refresh credentials never enter
// JavaScript. Serialize rotations here so two tabs cannot replay the same token.
public sealed class BrowserSessions(DevelopmentEmailAuthentication authentication)
{
    private readonly object gate = new();
    private readonly Dictionary<string, AccountSession> sessions = new(StringComparer.Ordinal);

    public string Create(AccountSession account)
    {
        DeviceBoundAccountAdmission.RequireAccepted();
        var cookie = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        lock (gate) sessions.Add(Digest(cookie), account);
        return cookie;
    }

    public BrowserAccount? Authenticate(string? cookie)
    {
        DeviceBoundAccountAdmission.RequireAccepted();
        if (cookie is not { Length: 64 }) return null;
        lock (gate)
        {
            var key = Digest(cookie);
            if (!sessions.TryGetValue(key, out var previous)) return null;
            var current = authentication.Refresh(previous.RefreshToken);
            if (current is null)
            {
                sessions.Remove(key);
                return null;
            }
            sessions[key] = current;
            return new BrowserAccount(current.AccountId, current.ExpiresAt, current.DisplayName);
        }
    }

    public void Logout(string? cookie)
    {
        if (cookie is not { Length: 64 }) return;
        lock (gate)
            if (sessions.Remove(Digest(cookie), out var account)) authentication.Logout(account.RefreshToken);
    }

    private static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
