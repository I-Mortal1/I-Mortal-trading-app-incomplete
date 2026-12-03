using System.Security.Cryptography;
using System.Text;
namespace IMortal.AccountAuthentication;

public sealed record TradeFeeConsent(bool Accepted, string Version, string PolicyDigest);
public sealed record RecordedTradeFeeConsent(string Version, string PolicyDigest, DateTimeOffset AcceptedAt);

// Policy acceptance is NOT wallet spending authority. Production must persist
// this receipt encrypted/anchored and bind it to native fee authorization.
public static class PlatformTradeFeePolicy
{
    public const string Version = "imortal-platform-fee-v4";
    public const string Text = "I agree to the I-Mortal trading fee policy. Ordinary DEX agent orders carry a fixed fee of 0.05 USDC per fully completed live order, including collection gas and settlement-provider costs within that amount, collected in native USDC on Base. All CEX orders are exempt from the fixed I-Mortal platform fee: no 0.05 USDC debit, wallet fee reserve or separate I-Mortal withdrawal applies. CEX revenue is limited to exchange-paid broker rebates or revenue sharing under each approved provider program. The exchange determines eligible trades, rates, fee currencies, settlement timing and adjustments; no universal broker rate or guaranteed rebate applies. No additional user markup is configured or authorized by this policy. The applicable exchange fee schedule and broker relationship must be disclosed before live trading. Hyperliquid uses only its separately disclosed and user-approved builder fee on eligible fills, with no additional 0.05 USDC platform fee. Hyperliquid sets maximum builder rates of 0.1% for perpetuals and 1% for eligible spot sells; spot buys are not covered by this builder-fee mechanism. There is no mandatory standard builder rate. The exact configured rate must be shown and approved before Hyperliquid trading; no rate is currently configured. Partial fills may incur Hyperliquid builder fees even if the rest of the order is cancelled. Manual Swap, Buy, Sell, Receive and Send actions, including individual chat-requested transactions, are exempt from the fixed platform fee. For the ordinary DEX fixed fee, paper, failed and cancelled orders are excluded and no fee is charged per partial fill. I authorize fixed-fee collection only for ordinary DEX agent trades within my separately approved bounded fee permission. Missing, expired or revoked trading authorization blocks new live agent orders; missing fee funding blocks only trades subject to the ordinary DEX fixed fee. Separate trading, network, exchange or bridging costs are not included. On-chain fee recipients are public. Live broker integrations and collection are not currently active.";
    public static string PolicyDigest { get; } = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Text)));
    public static void Require(TradeFeeConsent? consent)
    {
        if (consent is null || !consent.Accepted || consent.Version != Version || consent.PolicyDigest != PolicyDigest)
            throw new ArgumentException("Accept the current platform fee policy to register.");
    }
}
