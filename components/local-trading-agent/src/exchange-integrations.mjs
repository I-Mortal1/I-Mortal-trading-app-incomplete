// Research inventory, not a claim that credentials, consent or hardware exist.
// A CLI is optional desktop tooling; API adapters remain the live execution path.
export const exchangeIntegrations=Object.freeze({
 robinhood:{execution:'robinhood-api',agentTool:'hosted-mcp',url:'https://robinhood.com/us/en/support/articles/agentic-trading-overview/',cli:null,liveBlocker:'permission-introspection'},
 binance:{execution:'ccxt',agentTool:'official-cli',url:'https://github.com/binance/binance-cli',cli:'@binance/binance-cli',liveBlocker:'native-enrollment-and-trade-only-credentials'},
 coinbase:{execution:'ccxt-or-approved-oauth',agentTool:'official-cli-and-hosted-mcp',url:'https://github.com/coinbase/agents',cli:'@coinbase/coinbase-cli',liveBlocker:'native-enrollment-and-trade-only-credentials'},
 bybit:{execution:'ccxt',agentTool:'official-api-skills',url:'https://github.com/bybit-exchange/skills',cli:null,liveBlocker:'native-enrollment-and-trade-only-credentials'},
 bitget:{execution:'ccxt',agentTool:'official-cli',url:'https://github.com/Bitget-AI/agent-cli',cli:'@bitget-ai/bitget-agent-cli',liveBlocker:'spot-permission-introspection'},
 kraken:{execution:'ccxt',agentTool:'official-cli',url:'https://github.com/krakenfx/kraken-cli',cli:'kraken',liveBlocker:'native-enrollment-and-trade-only-credentials'},
 lbank:{execution:'ccxt',agentTool:'official-api-sdk',url:'https://www.lbank.com/docs/index.html',cli:null,liveBlocker:'native-enrollment-and-trade-only-credentials'},
 okx:{execution:'ccxt',agentTool:'official-cli',url:'https://www.okx.com/docs-v5/agent_en/',cli:'@okx_ai/okx-trade-cli',liveBlocker:'native-enrollment-and-trade-only-credentials'},
 kucoin:{execution:'ccxt',agentTool:'official-api-skills',url:'https://www.kucoin.com/docs-new/kucoin_skills_hub',cli:null,liveBlocker:'native-enrollment-and-trade-only-credentials'}
});
export const nativePlatforms=Object.freeze({
 windows:{transport:'webview2',desktopCli:'wsl',hardware:'tpm',backendImplemented:false},
 macos:{transport:'wkwebview-reply',desktopCli:'native',hardware:'secure-enclave',backendImplemented:false},
 ios:{transport:'wkwebview-reply',desktopCli:null,hardware:'secure-enclave',backendImplemented:false},
 android:{transport:'androidx-origin-listener',desktopCli:null,hardware:'strongbox',backendImplemented:false},
 linux:{transport:'webkitgtk-top-frame-capability',desktopCli:'native',hardware:'tpm2',backendImplemented:false}
});
