# I-Mortal trading app/wallet, incomplete

I‑Mortal is a pre-launch wallet and exchange-interface project. Its aim is to let people review, authorize, and track their own transactions from one interface, with gas and price estimates shown before approval and verified transaction details shown after settlement. Its longer-term design allows users to connect existing exchange accounts and give an automated trading session limited, revocable authority.

The repository describes the **full I‑Mortal product**. The proposed Uniswap grant funds one part of it: reliable multichain quotes, gas estimates, protected execution, and explorer-linked receipts. The public website and real-fund trading are pending their release gates.

| Product area | What I‑Mortal is building |
|---|---|
| Manual wallet and DEX transactions | Buy, sell, send, receive, and swap where the chain and route support them. Review quotes and gas, authorize the transaction, and inspect its verified receipt. |
| Automated DEX and CEX trading | Link existing exchange accounts or select eligible wallet-based DEX routes, authorize bounded sessions, track principal and P&L across venues, and stop active trading from the exchange selector or BNKR chat. |
| 1claw signing integration | A proposed protected participant for eligible agent routes, paired with an independent signer under transaction-specific controls. |
| BNKR LLM integration | A conversational wallet interface that can explain account and market data and propose bounded actions for independent authorization. |
| Inference collection and marketplace workflows | Collect approved agent-generated analytics into account holdings, manage internal licensing drafts, and prepare compatible provider integrations. |

## Read the project

- [Product and architecture](docs/ARCHITECTURE.md) covers the wallet, accounts, provider interfaces, signing boundaries, and all client platforms.
- [Full feature catalog](docs/FEATURES.md) covers user workflows, the named venues and providers, source entry points, and what remains before activation.
- [Security infrastructure](docs/SECURITY_ARCHITECTURE.md) maps controls across all five native platforms and the browser to the staged source, recorded checks, and remaining acceptance requirements.
- [Verified work](docs/VERIFICATION.md) records the scope and limits of retained local diagnostics.
- [Remaining work](docs/ROADMAP.md) covers the Uniswap pilot, wider venue integration, and trading-model training and assessment.
- [Publication scope](docs/PUBLICATION_SCOPE.md) explains the staged files, withheld material, and demo status.
- [Source inventory](SOURCE-INVENTORY.json) records SHA‑256 hashes of staged source files.

The trading model, its training data, weights, strategies, and tuning artifacts are excluded. Software that defines the app’s integration boundaries may still refer to model proposals and authorization, since those interfaces are part of the wallet and session design.
