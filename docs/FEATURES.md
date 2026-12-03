# Full feature catalog

I‑Mortal brings a wallet, exchange sessions, conversational assistance, and inference collection into one account experience. This catalog describes the intended product and the implementation boundaries visible in the reviewed source snapshot. Venue and provider names identify routes under development. Current verification is recorded separately in [Verified development work](VERIFICATION.md).

## Manual wallet and Uniswap

The wallet is designed to let users select a network and asset, inspect a quote and estimated network fee, and approve a transaction from their device. A swap, buy, or sell uses a supported execution route. A send is a network transfer and a receive is observed and confirmed through wallet history. The transaction view is designed to display verified amounts and fees, confirmation details, the transaction hash, and the correct explorer link.

Uniswap is the primary multichain DEX integration. The implementation separates chain and token discovery, router and Permit2 configuration, quoting, simulation, authorization, settlement verification, and receipt display. Network IDs, token contracts, router versions, and fee denominations are network-specific. ZKsync has a distinct deployment and state-verification path. Unsupported combinations show as unavailable. User-controlled, protected approval and an independent HSM-backed approval are the intended manual signing arrangement.

Review the [DEX adapter](../components/local-trading-agent/src/dex.mjs), [manual preflight](../components/local-trading-agent/src/swap-preflight.mjs), and [transaction display](../components/account-authentication-host/wwwroot/wallet-transactions.js).

## Other DEXs and automated DEX sessions

The venue catalog includes **PancakeSwap, Aerodrome, Curve, Jupiter, Raydium, and Hyperliquid** alongside Uniswap. The source distinguishes EVM routes, Solana routes, and Hyperliquid’s separate trading workflow. Each venue and network needs its own validated contracts or market identifiers, fee and slippage limits, simulation or order review, and settlement evidence. Availability of manual actions and automated sessions can differ by route.

A DEX agent session is designed to operate under a user-approved scope for wallet, chain, venue, assets, spending, contract calls, and expiry. It proposes transactions through an explicit execution boundary. Independent authorization, replay protection, protected approval, and checked broadcasting remain required. Every session can be retired and tracked through the shared Agent Trade interface. A user can select a wallet-based agent route without using BNKR or 1claw where an independently qualified I‑Mortal protected signing route is available.

Review the [venue catalog](../components/account-authentication-host/wwwroot/exchange-connection-routes.mjs) and [delegated swap preflight](../components/local-trading-agent/src/session-swap-preflight.mjs).

## CEX account linking and agent trading

The catalog includes **Binance, Bitget, Bybit, Coinbase, Kraken, KuCoin, LBank, OKX, and Robinhood**. The design lets users select a venue and use a single **Link account** action for an existing account. The selected venue determines the supported consent or credential enrollment flow. The protected connector is responsible for scope, identity, status, revocation, and reconciliation. The model and app interface receive bounded account and order data while provider credentials stay at the protected boundary.

For an authorized venue, the agent can propose activity within the user’s bounded session and the linked account’s permissions. The design tracks orders, fills, fees, balances, and session status and reconciles uncertain outcomes before repeating an action. Funding and settlement rules depend on the venue and must be verified separately. Commercial activation also depends on the applicable venue agreements and regulatory requirements.

The **Agent Trade** dashboard is designed to show principal and P&L for one session or an aggregate across simultaneous CEX and DEX sessions. **Stop Active Trade** and the corresponding BNKR command retire the scoped trading authority. Existing or uncertain orders still require reconciliation. Stale or incomplete data must remain unavailable until the system has fresh evidence.

Review the [CEX adapter](../components/local-trading-agent/src/cex.mjs), [stop control](../components/account-authentication-host/wwwroot/agent-trade-stop.mjs), and [dashboard calculation boundary](../components/account-authentication-host/wwwroot/agent-trade-performance.mjs).

## 1claw protected signing

1claw is part of the planned signing architecture for users who choose the 1claw and BNKR route. Its role is a separately protected participant paired with an independent HSM-backed signer for eligible agent trades. Authorization is intended to bind the exact transaction, user, session, venue, limits, and a short validity window. The project requires just-in-time binding, zero-knowledge verification where specified by the signing design, replay protection, and independent enforcement that neither approval can complete the operation alone.

The snapshot contains the adapter boundary and public envelope checks. The legacy signing method is deliberately retired and denies execution. Live 1claw enrollment, provider permissions, the current dual-approval protocol, and deployment evidence remain pending. A linked Bankr messaging account grants no signing authority.

Review the [1claw adapter and envelope boundary](../components/local-trading-agent/src/oneclaw-evm-signer.mjs).

## BNKR conversational interface

BNKR is the external LLM integration for the wallet’s chat surface. The conversation design supports market questions, balance and transaction summaries, trade and session status, and bounded proposals to start an eligible session or review an individual transaction. Stop requests are handled through the trading session controls. Account linking and authority grants follow their own user-approved flows.

The LLM sees permitted data and structured outcomes from tools. The independent app boundary validates proposals and requires the applicable user and signer authorization. Market observations and account P&L come from their data sources and carry their own availability and freshness limits. Provider account enrollment, approved gateway access, and end-to-end live use remain pending. The separate I‑Mortal trading model and its training or fitting material are outside this source snapshot.

Review the [conversation coordinator](../components/local-trading-agent/src/bankr-conversation.mjs) and [model broker](../components/local-trading-agent/src/bankr-model-broker.mjs).

## Inference collection, holdings, and marketplaces

The inference workflow is intended to collect approved outputs from an authenticated agent session, such as completed trading or market analytics. A native collector checks the output reference and current collection policy, then hands the export to account-scoped storage. Holdings and internal licensing drafts are designed to track inventory and reservations without duplicating an output or overselling a licence. Users can inspect their holdings and configure eligible collection preferences.

The UI represents **Akash, Bittensor, io.net, Morpheus, Nosana, and Surplus Intelligence**. The source records different paths for account identification, inference consumption, compute jobs, and seller or model-serving enrollment. These provider offerings are distinct from licensing a finished analytics report. Publishing an offer, fulfilling it, recording a sale, and reconciling a payout are separate states. Bittensor is marked Coming soon in the reviewed onboarding implementation.

Source and fixtures cover holdings, account and collection boundaries, and serving coordination. Provider enrollment, a production durable collection commit, release of a privacy-reviewed serving or licensing workflow, and external settlement and payouts remain pending. Neither collection nor an internal draft indicates revenue.

Review the [inference marketplace UI](../components/account-authentication-host/wwwroot/inference-markets.js), [holdings storage boundary](../components/account-authentication-host/InferenceHoldings.cs), and the [collection adapter](../components/local-trading-agent/src/inference-collector.mjs).
