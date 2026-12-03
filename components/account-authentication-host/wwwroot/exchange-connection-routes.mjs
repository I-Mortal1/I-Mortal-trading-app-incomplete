// Presentation routing only; native authority independently authorizes execution.
export function exchangeConnectionKind(profile){return profile?.id==='hyperliquid'?'hyper':profile?.category;}
export function exchangeConnectionChoices(providers,kind){
 if(!['cex','dex','hyper'].includes(kind))throw Error('UNKNOWN_CONNECTION_KIND');
 return providers.filter(profile=>exchangeConnectionKind(profile)===kind);
}
export function exchangeConnectionLabel(profile){return profile?.id==='hyperliquid'?'Connect Hyper':profile?.category==='cex'?'Connect CEX':'Connect DEX';}

// Documented setup paths only. Availability and scopes come from native authority.
const cexLinkProfiles = new Map([
 ['binance', 'Binance Login requires partner access. Approved native API key enrollment may also be available.'],
 ['bitget', 'Bitget Fast API requires broker approval. Approved native API key enrollment may also be available.'],
 ['bybit', 'Bybit uses broker OAuth for eligible accounts and regions.'],
 ['coinbase', 'Coinbase uses OAuth with permission for the selected portfolio.'],
 ['kraken', 'Kraken Connect uses provider consent. Approved native API key enrollment may also be available.'],
 ['kucoin', 'KuCoin uses broker Fast API with scoped account permissions.'],
 ['lbank', 'Create a scoped API key in LBank API Settings, then complete protected native enrollment.'],
 ['okx', 'OKX uses broker Fast API. Read-only access is separate from trading permissions.'],
 ['robinhood', 'Register the protected signer public key and select the permitted actions in Robinhood Crypto settings.']
]);
export function existingCexLinkSetup(exchangeId) {
 return cexLinkProfiles.get(exchangeId) ?? null;
}

// Fixed public navigation destinations. The fetched catalog cannot supply link targets.
const documentationUrls = new Map([
 ["robinhood", "https://docs.robinhood.com/crypto/trading/"],
 ["binance", "https://developers.binance.com/en/docs/introduction"],
 ["coinbase", "https://docs.cdp.coinbase.com/coinbase-app/advanced-trade-apis/overview"],
 ["bybit", "https://bybit-exchange.github.io/docs/v5/guide"],
 ["bitget", "https://www.bitget.com/docs"],
 ["kraken", "https://docs.kraken.com/exchange/guides/rest/authentication"],
 ["lbank", "https://www.lbank.com/docs/index.html"],
 ["okx", "https://www.okx.com/docs-v5/en/"],
 ["kucoin", "https://www.kucoin.com/docs-new/authentication"],
 ["uniswap", "https://developers.uniswap.org/docs/protocols/universal-router/overview"],
 ["pancakeswap", "https://developer.pancakeswap.finance/"],
 ["aerodrome", "https://github.com/aerodrome-finance/contracts"],
 ["hyperliquid", "https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/nonces-and-api-wallets"],
 ["jupiter", "https://developers.jup.ag/docs/get-started"],
 ["raydium", "https://docs.raydium.io/"],
 ["curve", "https://docs.curve.finance/"],
]);
export function exchangeDocumentationUrl(exchangeId) {
 return documentationUrls.get(exchangeId) ?? null;
}

// Setup instructions come from the application, independent of discovery data.
const cexRequirements = Object.freeze([
 "Verified owner device",
 "Verified exchange account and regional eligibility",
 "Credential binding through attested native enrollment",
 "Verified read/trade permissions with withdrawals disabled",
 "Device-approved agent trading policy",
 "Verified provider-enforced agent-only trading account",
 "Verified provider broker enrollment, account attribution and disclosed exchange fee schedule",
]);
const dexRequirements = Object.freeze([
 "Verified owner device",
 "Provisioned compatible wallet",
 "Verified chain and exchange deployment",
 "Local delegated signer binding",
 "Device-approved scoped trading grant",
]);
const hyperRequirements = Object.freeze([
 "Verified owner device",
 "Provisioned compatible wallet",
 "Verified chain and exchange deployment",
 "Local delegated signer binding",
 "Device-approved scoped trading grant",
 "Hyperliquid approved agent wallet and nonce adapter",
 "Verified HyperCore account and approved agent signer",
 "Main-wallet builder-fee approval and disclosed configured rate",
 "Confirmed HyperCore funding; no automatic deposit on connection",
]);
const solanaRequirements = Object.freeze([
 "Verified owner device",
 "Provisioned compatible wallet",
 "Verified chain and exchange deployment",
 "Local delegated signer binding",
 "Device-approved scoped trading grant",
 "Solana signing and delegation adapter",
]);
const setupGuidance = new Map([
 ["robinhood", Object.freeze({note: "Robinhood Crypto API; US customers only. Dedicated I-Mortal TEE Ed25519 signer; private-key import is disabled. Attested deployment and permission verification pending. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified.", requirements: cexRequirements})],
 ["binance", Object.freeze({note: "Select the correct regional exchange product; Binance and Binance.US are distinct integrations. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified. Institutional off-exchange custody programs exist; separate eligibility, custody and cost review is required.", requirements: cexRequirements})],
 ["coinbase", Object.freeze({note: "Link a compatible CDP API key, or use Coinbase OAuth after I-Mortal app registration, callback and secure token broker configuration. Trade-only account/portfolio access must be verified. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified.", requirements: cexRequirements})],
 ["bybit", Object.freeze({note: "V5 API; regional endpoint and account eligibility must be verified. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified. Institutional off-exchange custody programs exist; separate eligibility, custody and cost review is required.", requirements: cexRequirements})],
 ["bitget", Object.freeze({note: "Account mode and API version must be verified before selecting endpoints. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified. Institutional off-exchange custody programs exist; separate eligibility, custody and cost review is required.", requirements: cexRequirements})],
 ["kraken", Object.freeze({note: "Spot REST API with a serialized monotonic nonce per credential. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified.", requirements: cexRequirements})],
 ["lbank", Object.freeze({note: "V2 API with exchange-specific canonicalization and permission verification. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified.", requirements: cexRequirements})],
 ["okx", Object.freeze({note: "V5 API; regional domain, environment and account mode must match. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified. Institutional off-exchange custody programs exist; separate eligibility, custody and cost review is required.", requirements: cexRequirements})],
 ["kucoin", Object.freeze({note: "API key version and passphrase signing must match the exchange credential. Trading uses exchange-account funds; direct settlement from I-Mortal is not verified. Institutional off-exchange custody programs exist; separate eligibility, custody and cost review is required.", requirements: cexRequirements})],
 ["uniswap", Object.freeze({note: "Universal Router and Permit2; verify each chain/version deployment and decode all commands. Network gas is paid by your individual I-Mortal wallet at the approved network fee cap, with no added gas markup. Approvals and failed transactions may incur normal network fees. Native fee enforcement is not yet activated.", requirements: dexRequirements})],
 ["pancakeswap", Object.freeze({note: "Use the selected chain’s reviewed router and approval limits. Network gas is paid by your individual I-Mortal wallet at the approved network fee cap, with no added gas markup. Approvals and failed transactions may incur normal network fees. Native fee enforcement is not yet activated.", requirements: dexRequirements})],
 ["aerodrome", Object.freeze({note: "Base deployment; classic and concentrated-liquidity routes require distinct reviewed adapters. Network gas is paid by your individual I-Mortal wallet at the approved network fee cap, with no added gas markup. Approvals and failed transactions may incur normal network fees. Native fee enforcement is not yet activated.", requirements: dexRequirements})],
 ["hyperliquid", Object.freeze({note: "Requires native Hyperliquid account authorization and agent-wallet nonce handling. Solidity ownership does not automatically authorize it. Hyperliquid uses its own collateral and trading-fee model; deposits/bridges can incur network costs. Direct external-wallet settlement is not established. Hyperliquid uses only its separately disclosed and approved builder fee; the fixed 0.05 USDC platform fee is excluded. No builder rate is configured.", requirements: hyperRequirements})],
 ["jupiter", Object.freeze({note: "Requires a separate Solana wallet authorization and reviewed transaction instructions. Network gas is paid by your individual I-Mortal wallet at the approved network fee cap, with no added gas markup. Approvals and failed transactions may incur normal network fees. Native fee enforcement is not yet activated.", requirements: solanaRequirements})],
 ["raydium", Object.freeze({note: "Requires Solana program/transaction verification and a compatible signer. Network gas is paid by your individual I-Mortal wallet at the approved network fee cap, with no added gas markup. Approvals and failed transactions may incur normal network fees. Native fee enforcement is not yet activated.", requirements: solanaRequirements})],
 ["curve", Object.freeze({note: "Review the chosen pool/router deployment and token indices on each chain. Network gas is paid by your individual I-Mortal wallet at the approved network fee cap, with no added gas markup. Approvals and failed transactions may incur normal network fees. Native fee enforcement is not yet activated.", requirements: dexRequirements})],
]);
export function exchangeSetupGuidance(exchangeId) {
 return setupGuidance.get(exchangeId) ?? null;
}

// The wallet uses these bundled provider identities and network labels for selection.
export const exchangeProviderSelection = Object.freeze([
 Object.freeze({id: "robinhood", name: "Robinhood", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "binance", name: "Binance", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "coinbase", name: "Coinbase", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "bybit", name: "Bybit", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "bitget", name: "Bitget", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "kraken", name: "Kraken", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "lbank", name: "LBank", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "okx", name: "OKX", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "kucoin", name: "KuCoin", category: "cex",
  networks: Object.freeze(["Exchange account"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "uniswap", name: "Uniswap", category: "dex",
  networks: Object.freeze(["Arbitrum", "Arc", "Avalanche", "BNB Chain", "Base", "Boba", "Celo", "Ethereum", "Filecoin", "Gnosis", "HyperEVM", "Ink", "Lens", "Linea", "Mantle", "MegaETH", "Monad", "Moonbeam", "Optimism", "Polygon", "Robinhood Chain", "Scroll", "Sei", "Soneium", "Sonic", "Taiko", "Tempo", "Unichain", "World Chain", "X Layer", "ZKsync", "Zora"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "pancakeswap", name: "PancakeSwap", category: "dex",
  networks: Object.freeze(["BNB Chain", "Ethereum", "Arbitrum", "Linea", "Base", "opBNB", "ZKsync Era", "Monad", "Robinhood Chain", "Aptos", "Solana"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "aerodrome", name: "Aerodrome Finance", category: "dex",
  networks: Object.freeze(["Base"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "hyperliquid", name: "Hyperliquid", category: "dex",
  networks: Object.freeze(["Hyperliquid"]), networkLabels: Object.freeze({"Hyperliquid": "HyperCore mainnet (spot and perpetuals)"})}),
 Object.freeze({id: "jupiter", name: "Jupiter", category: "dex",
  networks: Object.freeze(["Solana"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "raydium", name: "Raydium", category: "dex",
  networks: Object.freeze(["Solana"]), networkLabels: Object.freeze({})}),
 Object.freeze({id: "curve", name: "Curve Finance", category: "dex",
  networks: Object.freeze(["Ethereum", "Optimism", "BNB Chain", "Gnosis", "Polygon", "Sonic", "X Layer", "Fantom", "Fraxtal", "ZKsync", "HyperEVM", "Moonbeam", "Kava", "Mantle", "Base", "Arbitrum", "Celo", "Avalanche", "Aurora"]), networkLabels: Object.freeze({})}),
]);
