# Product and architecture

## Wallet and exchange experience

The wallet is intended to show assets and account value, let the user buy, sell, send, receive, or swap, and explain the scope and cost of any proposed transaction. A quote is tied to the selected chain and assets. A simulation estimates execution and cost against known chain state. A confirmed receipt must come from verified settlement evidence and can show a chain-specific explorer link, amount, fee, and confirmation details. The estimated and actual fee are separate amounts.

Manual Uniswap execution and automated venue sessions have different approval flows. Manual execution is user initiated and is intended to require protected approval of the transaction. An automated session may propose trades within approved venue, asset, contract, amount, and expiry limits. The user can request session retirement through the manual control or chat. Retirement is intended to block new submissions and reconcile orders that may already be in flight. Portfolio reporting is designed to show principal and P&L across individual and combined sessions using verified trade data.

The CEX design links an existing user account through the venue’s supported authorization flow. It includes a shared venue-selection interface and separate adapter and credential boundaries. The user’s ability to link an account, view its data, place trades, or cancel orders depends on the venue’s permissions and accepted release scope.

## Account, device, and transaction boundaries

The registration design establishes durable membership and a hardware-bound device identity. A linked device must be enrolled separately. When recovery changes the authoritative device, the old device’s access and sessions must be revoked. Account deletion has its own lifecycle, independent of expiring or revoking a session.

The app constructs an intent. An independent policy boundary checks what can be done. Authorization binds the reviewed operation to the user, device or session, venue, assets, amount, and expiry. The approved signer evaluates the exact authorization before issuing an artifact the broadcaster can use. The project requires two separately protected approvals where applicable and forbids a single approval from satisfying the pair. Just-in-time authorization, proof binding, replay protection, and independent verification are part of the design. Private signing keys and provider credentials stay within their approved protected boundaries, and the app and model receive only scoped public data and outcomes.

## Source map

| Surface | Principal staged source |
|---|---|
| Browser wallet, quotes, history, account dialogs | `components/account-authentication-host/wwwroot/` and `components/browser-extension/` |
| Windows host and hardware integration | `components/windows-device-host/`, `components/desktop-device-keys/` |
| Linux host and process boundaries | `components/linux-device-host/`, `components/analysis-worker-containment/` |
| Android | `components/android/src/`, `components/android/web-host/` |
| iOS and macOS | `components/apple/Sources/`, `components/apple/WalletApp/` and Apple companion targets |
| Account and session server | `components/account-authentication/`, `components/native-device-session-server/`, `components/native-session-storage/` |
| Quotes, venue integration, and transaction review | `components/local-trading-agent/src/`, `components/wallet-contracts/` |
| Protected custody and execution | `components/tee-wallet-custody/`, `components/execution-signing-boundary/`, `components/tee-channel/` |
| Replay, checkpoint, and admission | `components/staged-replay-store/`, `components/I_Mortal-journal-checkpoint-candidate/`, `components/I_Mortal-native-database-admission/` |
| Shared trust and registration contracts | `src/` |

These are source locations, not claims about shipped targets. Per-platform release and hardware verification are tracked separately.

## Scope of the grant

The proposed increment covers reproducible network coverage for quotes, gas estimates, and confirmed receipts, followed by verification of the protected execution path and a limited pilot when applicable approvals are in place. The CEX brokerage path and trading strategy qualification are separate workstreams.
