# Remaining work

## Uniswap grant milestones

1. **Network and receipt verification.** Finalize the supported chain matrix. Verify exact chain IDs, asset metadata, quote scope, native and alternate fee denominations, and canonical gas balance reads. Establish which routes support broadcast, receipt finality, reorg handling, and correct explorer linking. Complete the separate ZKsync runtime path under the same evidence standard.
2. **Protected execution.** Qualify the provider and signing authorities, validate exact transaction and approval binding, and test deadline, revocation, and replay defenses with accepted components. Complete independent review and retest any fixes before opening a real-fund route.
3. **Limited pilot.** Establish the approved public origin, verified TLS, runtime isolation, database boundaries, and monitoring. Start a limited pilot only after applicable authorizations are verified. Measure quote and gas display coverage, settlement accuracy, swap completion, and receipt completeness.

## Wider product completion

- **Accounts and device authority.** Finish real-device registration, key provisioning, durable membership, linking, recovery and previous-device revocation, deletion, and accepted notification delivery.
- **Wallet features.** Qualify send, receive, buy, sell, and swap separately per network. Verify deposit matching, fee settlement, explorer receipt integrity, and operation during reorganizations and outages.
- **CEX and additional DEX venues.** Complete accepted provider integration, protected credential enrollment, broker permissions, the existing-account linking flow, authorized execution, and verified dashboard feeds. Confirm each venue’s rules and applicable licensing before activation.
- **1claw and BNKR.** Qualify protected 1claw enrollment, independent HSM-backed approval, exact transaction and session bindings, and revocation. Verify BNKR gateway access, least-privilege tool routing, native account and consent flows, and complete request-to-stop behavior in approved runtimes.
- **Inference collection and provider workflows.** Qualify authenticated export, durable deduplication and holdings updates, draft licensing, and privacy review. Verify provider-specific eligibility and account permissions before enabling serving or publication. Complete fulfillment, revenue recognition, and payout reconciliation separately for each supported route.
- **Stop and dashboard.** Qualify manual and prompt-driven session retirement on both DEX and CEX. Measure stop latency and handling of in-flight orders. Verify principal and P&L across single sessions and multiple simultaneous venues.
- **Platform and packaging.** Reconcile exact-package evidence, qualify Windows, Linux, Android, iOS, macOS, and browser behavior, and verify distribution artifacts independently. Demonstrate device, OS, process, and network isolation.
- **Operations.** Verify deployment authority, maintain the project’s USD 300 monthly cap for existing and incremental operating costs, and test capacity, rollback, incident response, backup, and recovery. Public website publishing and production VM and database integration remain pending.

## Trading model training and fitting

The model is deliberately excluded from this source snapshot. Work remaining includes defining a strategy and risk specification, obtaining authorised historical data, documenting its quality and licensing, separating training, validation and test periods, fitting and calibrating against reproducible baselines, and measuring performance out of sample. Evaluation must account for transaction fees, spreads, gas, slippage, liquidity, order latency, and market regime changes.

Before any real-fund use, validate the executable model against the same venue scopes, spend limits, isolation rules, and stop controls as other automated sessions. Use paper trading to evaluate operational behavior and rollback. No profitability or live model readiness is claimed.
