# Verified development work

Status snapshot, December 3, 2026. These are summaries of retained local project evidence. Suites overlap. Counts are per scope and should not be added as a coverage score. The source export itself has not rerun these tests.

See [Security infrastructure](SECURITY_ARCHITECTURE.md) for the control-by-control source map and the limits of each evidence layer.

| Area | Retained result | Boundary of the result |
|---|---|---|
| Uniswap wallet quote and settlement display | 41 configured chain profiles covered by the combined review, including unavailable-route cases. 205 synthetic receipt acceptances and 821 receipt denial cases passed. | This establishes local validation and fail-closed display behavior. Live gas and execution coverage across all networks remains incomplete. |
| Native fee presentation | The quote report records 21 positive and 231 denial wallet-quote cases. Eighteen mainnet profiles demonstrated readable synthetic fees. Celo, MegaETH, and Tempo retained raw synthetic fee units. | Fee metadata and unit conversion were tested with fixtures. Availability remains explicit per route. |
| Manual and delegated Uniswap swap preflight | 33 offline tests passed across current and retained swap suites. Two focused tests exercised 14 manual and delegated variants, including chain, block, height, and balance failures. | Uses synthetic transports. Protected providers must demonstrate canonical-hash balance reads and fresh chain data. |
| Driver denial | 12 denial cases passed in isolated WSL. An unqualified prepare or submit request stopped before accessing input hooks or provider callbacks. | The allowed signing and submission path still awaits qualification. |
| Release inventory and build denial | 510 pinned inputs, 39 paired checks, 17 entrypoint tests, and two assembly denials verified. | The release gate still reports build, production, and live signing denied. An actual production package is pending. |
| ZKsync gas distinction | 17 focused offline cases passed for quote and charged-gas separation. | The ZKsync-specific protected runtime and live integration are pending. |
| Wallet quote navigation | The offline UI race test checked that a late Base quote could not replace the result after selection changed to X Layer. | Real devices, accessibility, and released package behavior still need verification. |
| CEX account-link gateway | 45 focused checks passed on Windows and isolated Ubuntu WSL, covering protected setup and status binding and uncertain acknowledgements. | Successful examples used synthetic replies. Venue linking remains gated. |
| CEX binding journal | An unsigned review image passed 26 offline tests, including five cases covering concurrent evidence consumption, SQLite reopen, and replay rejection. | The checkpoint anchor and exchange effects were simulated. |
| Agent Trade dashboard and BNKR stop | Eight offline cases across four bridge adapters exercised overlapping stop requests, suppressed stale principal and P&L, and requested fresh results after both stops settled. | Packaged devices and live order reconciliation remain pending. |
| 1claw signing boundary | A retained historical diagnostic passed 12 retired-adapter denials and 20 public envelope cases per host on Windows and isolated Linux WSL. | The diagnostic covers a historical source set. It did not authorize live 1claw signing or a real transaction. |
| Inference collection and marketplace UI | The review snapshot contains provider cards, holdings and licence-draft storage, and a native collection interface. | This is source-level coverage. A durable deployed collector, real provider publication, external sales, and payout are unverified. |
| Account and transaction infrastructure | Prior local runs covered account activation binding, session persistence, replay, recovery revocation, wallet history readback, and stop-session handling in isolated fixtures. | Durable database and device integration with accepted production authorities remain pending. |
| PostgreSQL interoperability | Retained diagnostic scopes include 62 storage/driver checks and 50 checkpoint SQL/codec checks with disposable PostgreSQL. | Public test fixtures and synthetic authorities were used. |
| Website publication | The holding-page service unit passed an isolated parser diagnostic with four cases. | The frontend HTTPS connection and actual workload isolation remain unverified. Website publication is pending. |

## Interpreting results

- **Source reviewed** means the dataflow or source shape was inspected.
- **Offline test passed** means the stated behavior was reproduced with pinned inputs and the fixture described above.
- **Release verified** requires independently accepted, current packages and execution on the intended platforms and environment. None of the rows above by itself establishes that status.

Detailed private attestations, operator observations, signed material, cloud inventories, and raw run logs are withheld. The public report describes what can be claimed from them without exposing those inputs.
