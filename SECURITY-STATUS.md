# Security status of Allium v11.43

This file records what is fixed and what is still open from the internal review (`report 11.20.md`, `11.20-recom.md`, `11.21-migration-report.md`, `11.38-hs-quota-report.md`), checked against the v11.43 tree.

**How to read it.** The reports carry their own remediation tables from 2026-10-01/02. This file re-checks each claim against the code in this release. "Confirmed" means the fix is present in the source, its regression tests pass in the current test run (Client 671, Relays 858, Authority 877, all passing), and, where noted, a further check was run. **It does not mean I re-audited each fix for soundness.** The review was an internal read of the code; Allium has had no outside cryptographic review.

## The 17 findings

| # | Severity | Finding | Status in v11.43 | What was checked |
|---|---|---|---|---|
| 1 | High | Unverified vendored dependencies | **Fixed** for all three crates (Relays and Authority were brought under the same scheme afterwards) | `ci-check.sh` passes: vendor hashes for `vendor/` and `vendor-server/`, re-vendor diffs against crates.io for both, locked builds, `cargo audit`, `cargo deny`. Tampering with a vendored file, or adding one, is caught by `verify-vendor.sh` The GitHub workflow runs this on every push and has passed |
| 2 | High | Rendezvous session had no replay/reorder/truncation protection | **Fixed** | `seal_close`/`peer_closed` and sequence-numbered frames present; hidden-service end-to-end run passes |
| 3 | High | Guard discovery of hidden services via the rendezvous point | **Fixed** (vanguards, and a fail-closed extra hop for rendezvous circuits) | `vanguards.rs` present; `--allow-short-rendezvous` is off by default; service wrote `vanguards.state` in a live run |
| 4 | High | Visitors dial intro points named by the service | **Fixed** | `pick_intro_point` present; hidden-service end-to-end run passes |
| 5 | High | Authority memory exhaustion via oversized reassembly | **Fixed** | Request cap and per-peer limit present in `Authority/allium/src/dirwire.rs` |
| 6 | High | Exit memory exhaustion via per-stream reassemblers | **Fixed** (Relays and Authority) | `StreamReassemblers` present in both |
| 7 | High | Relay memory exhaustion via stream-0 reassembly | **Fixed** | Pre-join cap present in Relays `socksproxy.rs`/`hswire.rs` |
| 8 | High | Hidden-service and directory stores exhaustible by free identities | **Partly fixed** | Tenure-aware eviction, 2-hour lifetime cap, and a periodic `prune()` (`maybe_prune`) are present. **No proof of work or per-publish cost**, so a sustained flood still costs an attacker nothing; it now degrades service instead of locking out new services. `11.38-hs-quota-report.md` says this should be treated as open |
| 9 | High | A malicious exit can exhaust client memory | **Fixed** | Caps on `pending_write` and related tables present in `Client/src/socksproxy.rs` |
| 10 | Medium | Intro/rendezvous registrations evictable; service slots cloggable | **Mostly fixed** | Per-circuit caps and per-rendezvous-point slot share present. An attacker using many circuits or many rendezvous points is not stopped; that needs a per-introduction cost |
| 11 | Medium | Pre-auth CREATE fragment starvation | **Fixed** (fragmented and single-cell CREATEs) | `admit_first_fragment` and `push_gated` gate fragmented CREATEs; `handle_create` now does the same cookie check before it charges the per-address rate limiter, so forged-source CREATEs create no limiter buckets (test: 4,600 forged addresses left the limiter empty; it held 4,600 buckets before the change). Challenge replies on both paths share one global budget |
| 12 | Medium | UDP handling holds the global egress mutex across DNS | **Fixed** in Relays. Authority's `exit.rs` is an older copy that still has the problem, but nothing in the authority uses it | `handle_datagram_shared` present |
| 13 | Medium | Vote-parse panic in Relays/Authority | **Fixed** | Length check present in both. A fuzz test now feeds `decode_vote` and **fails when the check is removed** (checked by reintroducing the bug in a scratch copy) |
| 14 | Medium | Directory index gave no privacy against the authority | **Fixed** (blinded descriptors) with stated limits | Blinded descriptor decoder present; hidden-service end-to-end run passes. The authority still sees publish and fetch timing and source addresses. No outside review |
| 15 | Latent | Anonymous-relay pinning bypass | **Fixed** | `authenticate_relay` present in all three crates |
| 16 | Latent | Trust-first-use directory connections | **Not live** | Checked by running both binaries: a relay or client given `--authority` without `--trust-authority` refuses to start. Residual: in the *library*, passing `None` for the trust set means trust-first-use, which is an API footgun |
| 17 | Latent | Secret-dependent branch in ML-KEM `pke_decrypt` | **Fixed** for the compiler and target the report checked | The report confirmed it in release assembly. That is a property of that compiler and target, and a different build could differ. Cache-timing channels were not examined |

## Still open

These are known and not fixed in this release.

**Directory and network**
- **Extend timeouts under load.** A circuit occasionally gets no EXTENDED reply from the next hop. A client started right after the relays can also fail to extend to an exit; `testnet/start.sh` waits to avoid this.
- **No proof of work** on hidden-service publishes or introductions (#8, #10).

**Relays**
- **Exit relays cannot use more than one worker** (`ALLIUM_RELAY_WORKERS` above 1). Introduction and rendezvous state is per worker, and a hidden service and its visitors reach an exit through circuits the kernel hashes to different workers, so hidden services that pick such an exit fail. Making it work needs that state shared across workers, plus forwarding between them. The relay warns at start-up. Guards and middles are fine with more than one worker (see below). The default is 1.
- A relay on one worker uses one core, so a busy relay becomes CPU-bound sooner. Whether extra workers raise throughput has not been measured.

**Client**
- Uploads are capped near 40 KB/s by the per-cell send jitter. Acks are exempt; changing the rest affects the timing-privacy design.
- The Client's own `reliability.rs` was not checked for the unbounded ack-tracker gap that was fixed in the relays.

**Supply chain**
- Reproducible builds and signed releases are not done.

**Process**
- No outside cryptographic review.
- Findings were produced by reading the code; none were exploited.
- Behaviour under real network load and packet loss has not been measured; all end-to-end runs are single-machine loopback.

## Changes since the review reports

- **Multi-worker relays: fixed for guards and middles.** With several workers sharing one address (`SO_REUSEPORT`), the kernel hashes each incoming datagram to one worker by the sender's address. A relay's own EXTENDs went out of the shared socket, so the next hop's reply was usually hashed to a different worker that knew nothing about the circuit, and circuits through the relay failed (0 bytes). Each worker now also has a private outbound socket (an ephemeral port on the same host) for all traffic to its own next hops: the next hop sees that private port as its previous hop and replies there, and the serve loop reads both sockets. A single worker keeps using only the advertised port. Verified with the end-to-end script, which got 0 of 64 MB with 4 workers before and now passes at 39 MB/s with 4 and with 16 workers on guards and middles, and with three unit tests (traffic to a next hop leaves from the private socket and everything else from the listening port; replies on the private socket are handled; no change without the option; two mutations were each caught). **Exits are not fixed:** see the open items.
- **Relay first-publish timeout: cause found and fixed.** About 3% of relay starts on a loopback network failed their first publish ("guard handshake with authority timed out"). I reproduced it on the pre-fix build (6 of 195 relays; 0 of 250 on the fixed build). The cause: the authority's CREATE rate limiter is keyed by source IP (burst 40, 20/s), and every relay on one machine connects from `127.0.0.1`, so they share one bucket; each relay's startup does several handshakes, and the old code also charged the cookieless challenge CREATEs to that bucket. Instrumenting the authority showed about 22 rate-limited CREATEs per start of 13 relays, with the failures landing on relays whose retries were among the drops. The single-cell cookie fix above removes most of that load. Separately, a relay that fails a publish cycle used to wait a whole `--publish-interval` (20 minutes by default) before trying again; it now retries after 5 s, then 10 s, 20 s and so on up to 300 s (never longer than the interval). Checked by starting a relay while the authority was down: it published 5 s after its first failed cycle, where the old binary had still not published after 57 s. On a real network each relay has its own address and does not share a bucket; relays behind one NAT or on one host do.
- **Relays and Authority are now vendored** like the Client. Their dependencies (including `tokio`) live in `vendor-server/`, pinned by `vendor-server.sha256`; `Relays/.cargo/config.toml` and `Authority/.cargo/config.toml` make cargo read only that tree, so a build never touches the network. `verify-vendor.sh` checks both trees, `ci-check.sh` re-vendors both from their lockfiles and diffs against crates.io, and CI verifies them before every build. The tree is about 130 MB because it keeps every platform's crates exactly as `cargo vendor` produces them.
- **CI now runs the tests, the fuzz test and Miri**, not only the supply-chain checks: `cargo test --locked` for all three crates, the decoder fuzz test at 1,000,000 iterations, and Miri on the cell, fragment and layer tests. `cargo audit` and `cargo deny` were already there. The end-to-end scripts are not in CI.
- **Single-cell CREATE rate-limiter gap (finding #11): fixed** (Relays and Authority). `handle_create` charged the per-address rate limiter before checking the return-routability cookie, so a flood of forged-source CREATEs grew the limiter by one bucket per forged address. It now checks the cookie first and answers a cookieless CREATE with a challenge, charging nothing; challenge replies share the global budget the fragmented path already used. Two regression tests per crate: the flood test failed on the old code (4,600 buckets) and passes now, and a second test checks that a sender holding a valid cookie is still charged, completes its handshake, and is rate limited if it continues. The end-to-end scripts (which exercise relay-to-relay EXTENDs through this path) pass.
- **Vote/descriptor fetch race: fixed** (Client, Relays and Authority libraries). A client or relay took a signed vote, then fetched descriptors, and dropped any relay that republished in between (its new descriptor no longer matched the vote's digest), so it could work from a shortened relay list. `fetch_relay_directory` now notices when the vote lists relays with no matching descriptor and fetches a fresh vote and the descriptors again (up to 3 times, 400 ms apart); if some still do not match it logs that and continues without them. Measured on the loopback testnet with six relays republishing every 2 s: before, 6 of 60 fetches (10%) returned a short list (5 or 4 relays instead of 6); after, 60 of 60 returned all 6, for the client alone and for the new relays and client together. A regression test pins the property the retry relies on (a republished relay is reported missing until a fresh vote lists its new digest). Loopback only; not measured on a real network.
- Dependency advisories found by `cargo audit` and fixed: `ctutils` 0.4.2 → 0.4.8 (RUSTSEC-2026-0385, Client) and `tokio` 1.53.1 → 1.54.1 (RUSTSEC-2026-0386, Relays and Authority).
- `#![forbid(unsafe_code)]` on the Authority and Relays crates; the Client's only non-trivial `unsafe` block (`owned_circuit.rs`) was removed. Three `libc` calls remain in the Client's CLI binary.
- A dependency-free fuzz test of the wire decoders in all three crates (`tests/fuzz_decoders.rs`), including the signed-vote parser.
- Relays now print their public identity at startup, so an authority's `--authorities` allowlist can be built without extra tooling.
