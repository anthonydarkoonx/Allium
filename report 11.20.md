# Allium 11.20 Security Audit Report

**Date:** 2026-10-01
**Scope:** `Client/`, `Relays/`, `Authority/` (about 100k lines of Rust). Third-party code under `vendor/` was not audited, only how it is fetched and trusted.
**Method:** Four parallel manual code reviews: (1) crypto and handshake, (2) directory, consensus and authority, (3) relay, exit and SOCKS, (4) hidden services and supply chain.
**Limitations:** Findings come from reading the code. Nothing was exploited. The only code run was the existing Client and Relays unit tests (129 Client tests pass). Only critical and high-impact issues are listed.

## Summary

No remote code execution, broken core cryptography, consensus or signature bypass, or exit-policy bypass was found. The most serious issues are:

- weaknesses in hidden-service anonymity and session integrity
- many remote memory-exhaustion DoS vectors
- an unverified build supply chain

| # | Severity | Issue | Area |
|---|----------|-------|------|
| 1 | High | Unverified vendored dependencies and fetch script | Supply chain |
| 2 | High | No replay, reorder or truncation protection on the rendezvous session | Hidden services |
| 3 | High | Guard discovery of hidden services via client-chosen rendezvous point | Hidden services |
| 4 | High | Visitor deanonymization via unchecked intro points | Hidden services |
| 5 | High | Authority memory exhaustion via oversized reassembly buffers | Authority |
| 6 | High | Exit memory exhaustion via unbounded per-stream reassemblers | Exit |
| 7 | High | Relay memory exhaustion via stream-0 hidden-service reassembly | Relays |
| 8 | High | Hidden-service and directory stores exhaustible by free identities | Authority |
| 9 | High | A malicious exit can exhaust client memory | Client |
| 10 | Medium | Intro and rendezvous registrations evictable; service slots cloggable | Hidden services |
| 11 | Medium | Pre-auth CREATE fragment starvation | Relays |
| 12 | Medium | UDP handling holds the global egress mutex | Exit |
| 13 | Medium | Vote-parse panic in Authority and Relays crates | Consensus |
| 14 | Medium | Blinded directory index gives no privacy against the authority | Hidden services |
| 15 | Latent | Anonymous-relay pinning bypass flag | Handshake |
| 16 | Latent | Trust-first-use directory and introducer connections | Directory |
| 17 | Latent | Secret-dependent branch in ML-KEM `pke_decrypt` | Crypto |

## Findings

### 1. Unverified vendored dependencies and fetch script (High)

- **Where:** `Client/Cargo.toml:63-111`, `Client/scripts/fetch-vendor.sh`, `Client/building_directing.txt`.
- About 45 crates are patched to `path = "../vendor/..."`. These include all the crypto crates, `syn`, `proc-macro2` and `libc`. Path dependencies are not integrity-checked by `Cargo.lock`.
- The fetch script clones over HTTPS with no hash or signature verification.
- Five pins are mutable tags:
  - typenum `v1.20.1`
  - hybrid-array `v0.4.15`
  - rustc-version-rs `v0.4.1`
  - libc `0.2.189`
  - keccak `keccak-v0.2.2`
- The script's "already fetched" check looks for `.git`, but the existing `vendor/` tree has none, so nothing can re-verify what is on disk.
- `fiat-crypto` is never fetched by the script. `building_directing.txt` instructs `curl -L ... | tar xzf` with no checksum.
- `build.rs` scripts and proc-macros (typenum, libc, syn, semver) run at `cargo build`. A moved tag therefore means code execution on the build machine and a backdoored crypto library.
- The Client's crypto crates (`aes-gcm` 0.11.1, `ed25519-dalek` 3.0.0, `x25519-dalek` 3.0.0) differ from the stable 0.10 and 2.x used by Relays and Authority. They are path-patched to `../vendor/...` (not git dependencies), so `Cargo.lock` holds no checksum for them. The docs refer to a `.cargo/config.toml` that does not exist.
- **Status (updated):** commit pins, a checksum manifest (`vendor.sha256`, `verify-vendor.sh`), a verified build wrapper (`build.sh`) and supply-chain CI checks (`ci-check.sh`, `deny.toml`, `.github/workflows/ci.yml`) have been added. See `11.20-recom.md` #1 for what remains.
- **Fix:** Pin to full commit hashes, verify checksums or signatures, commit a hash manifest of the vendored tree, and drop the `curl | tar` instruction.

### 2. No replay, reorder or truncation protection on the rendezvous session (High)

- **Where:** `Client/src/hiddenservice.rs:1173-1205` (`HsSession`), `Client/src/crypto.rs:379-388` (`SaltAead::open`), used at `hsserver.rs:380` and `hsclient.rs:275`.
- `open()` reads the nonce from the wire and never tracks it. The AAD is empty, and there is no sequence number or close message.
- The rendezvous point re-seals each frame onto the partner circuit with fresh cell sequence numbers, so per-circuit replay windows never see a duplicate.
- **Impact:** A malicious rendezvous point can duplicate, drop, reorder or truncate frames undetected. For example, a replayed `POST /transfer` reaches the service's local socket twice.
- **Fix:** Add a sequence number and AAD (including direction), and add an authenticated close message.

### 3. Guard discovery of hidden services (High)

- **Where:** `hsserver.rs:724` (`resolve_entry_hops` called once), `:426`, `:269-284`, `:243-248`.
- The service uses one fixed guard and middle relay for every circuit, including circuits to a client-chosen rendezvous point. The rendezvous point only needs to be a directory-listed exit.
- **Exploit:** An attacker runs an exit and names it as the rendezvous point in INTRODUCE1. They learn the service's permanent middle relay and can repeat this on demand. Compromising that middle relay then reveals the guard, which sees the service's IP.
- **Fix:** Use vanguard-style layered rotation, or add hops for rendezvous circuits.

### 4. Visitor deanonymization via unchecked intro points (High)

- **Where:** `hsclient.rs:311-323`.
- The client builds circuits to the intro-point `host`, `port` and `relay_identity` taken from the service-controlled descriptor, with no directory check. The service side does check its rendezvous point (`hsserver.rs:243`).
- **Exploit:** A malicious service lists an intro point on an attacker node outside the directory. Every visitor's middle relay extends to that node, which learns the middle's IP. This enables guard discovery of visitors and lets the service make relays send UDP to arbitrary addresses.
- **Fix:** Require intro points to be in the verified directory.

### 5. Authority memory exhaustion via oversized reassembly buffers (High)

- **Where:** `Authority/allium/src/dirwire.rs:120-130` and `:774-785`, `directory.rs:1683-1690`. The Relays crate has the same cap.
- Each reassembled request is capped at about 137 MB, sized for the largest FETCH_REPLY. The authority only expects requests under about 70 KB, and it keeps up to 256 reassemblers.
- **Exploit:** Many circuits stream in-order fragments from offset 0 and never send FIN. 256 circuits at about 137 MB each is roughly 35 GB, so the process is OOM-killed. The attacker needs to pass return routability, which is on by default.
- **Fix:** Use a request cap of about 128 KB (large cap for replies only), key reassemblers by peer and circuit, and cap total bytes.

### 6. Exit memory exhaustion via unbounded per-stream reassemblers (High)

- **Where:** `Relays/allium/src/socksproxy.rs:1096-1112` (cap at `:538`), `fragment.rs:154,201-208`.
- `SocksExit::deliver` creates a reassembler for any `(circuit, stream_id)` without checking the stream exists. Each holds up to about 4 MB and 4096 are allowed (about 16 GB). The circuit forget hook (`:984-1030`) does not clean this table.
- **Exploit:** One circuit sends DATA cells with random stream IDs and offsets that skip 0, so nothing drains. The exit is OOM-killed.
- **Fix:** Drop DATA for unknown streams, cap bytes per circuit, and clean up on circuit close.

### 7. Relay memory exhaustion via stream-0 hidden-service reassembly (High)

- **Where:** `Relays/allium/src/socksproxy.rs:1136-1150`, `hswire.rs:75,448-465`, `relay.rs:833`.
- Any circuit can send non-FIN stream-0 fragments to any exit-capable relay with no role check. Each circuit can hold about 1 MiB, and 4096 are allowed (about 4 GiB). Only circuit close frees them.
- **Exploit:** Open thousands of cheap circuits and trickle fragments without FIN.
- **Fix:** Role-check the circuit, lower the per-circuit cap and add a total budget.

### 8. Hidden-service and directory stores exhaustible by free identities (High)

- **Where:** `Authority/allium/src/hiddenservice.rs:1149-1187` (`MAX_HS_DESCRIPTORS` = 4096 at `:1120`), `Client/src/hiddenservice.rs:1625,1704`, `Authority/allium/src/dirwire.rs:82-87`, `directory.rs:958-975`.
- Any validly self-signed descriptor is accepted. There is no allowlist, rate limit or proof of work, and each descriptor can be about 330 KB and lives up to 24 h.
- `prune()` has no production caller, so expired entries are never removed. After 4096 identities, every new service is refused with `StoreFull` until restart. That is also about 1.3 GB held on the authority.
- The relay directory (`by_identity`) has the same missing prune. When open, its only limit is 32 new identities per /16 per hour.
- **Fix:** Call `prune()` periodically, add per-source rate limits on publishes, and tighten the descriptor size cap.

### 9. A malicious exit can exhaust client memory (High)

- **Where:** `Client/src/socksproxy.rs:1316-1325,1354`, `Client/src/bin/allium_cli/pool.rs:81`.
- `pump_return_path` passes the exit-supplied `stream_id` to `write_to_stream`. For an unknown stream it appends to `pending_write[key]` with no size cap or existence check. `closed_streams` and `reassemblers` also grow for arbitrary IDs.
- **Exploit:** An exit chosen for a circuit streams data with fresh random stream IDs, and the client heap grows without bound.
- **Fix:** Reject data for unknown streams and cap `pending_write`.

### 10. Intro and rendezvous registrations evictable; service slots cloggable (Medium)

- **Evict registrations:**
  - **Where:** `Relays/allium/src/socksproxy.rs:1198-1205` and `:1249-1256`, with Authority equivalents at `:932-938` and `:983-988`.
  - ESTABLISH_INTRO accepts any self-signed random key with no per-circuit cap. When the table is full (4096), `keys().next()` evicts an arbitrary entry.
  - More than 4096 registrations down one circuit evict a legitimate service, and INTRODUCE1 returns "no such service". The service only sends keepalives and never re-registers. Pending rendezvous cookies are evictable the same way.
- **Clog the service:**
  - **Where:** `hsserver.rs:90,254-258,465`, relay limits at `Relays/allium/src/socksproxy.rs:554,564`.
  - Anyone can produce valid INTRODUCE1 envelopes, and the per-sender limit is keyed by circuit, so extra circuits bypass it.
  - Naming a real exit as the rendezvous point and never joining holds one of the service's 32 slots for about 35 s. A few circuits saturate it.
- **Fix:** Add per-circuit and per-key caps, evict by age or LRU, and add proof of work or rate limits on INTRODUCE1.

### 11. Pre-auth CREATE fragment starvation (Medium)

- **Where:** `Client/src/createfrag.rs:170-183`. The tables are created at `Relays/allium/src/relay.rs:1034` and `Authority/allium/src/relay.rs:999` with capacity 256.
- When the table is full, the oldest entry is evicted. The key includes a spoofable UDP source address and a random message ID, and every ML-KEM hybrid CREATE is multi-fragment.
- **Exploit:** Spraying more than 256 spoofed first fragments per round trip evicts legitimate ones, so post-quantum circuits cannot be created through that relay.

### 12. UDP handling holds the global egress mutex (Medium)

- **Where:** `Relays/allium/src/socksproxy.rs:1348-1372`, `exit.rs:656-710`.
- `serve_datagram` takes the egress lock and then awaits DNS resolution, which can block up to `EGRESS_TIMEOUT`. All other circuits queue on that lock.
- Only reachable when `--allow-udp-ports` is set (default empty).
- **Exploit:** Datagrams to hostnames whose nameserver never answers stall the exit for all users.

### 13. Vote-parse panic in Authority and Relays crates (Medium)

- **Where:** `Authority/allium/src/consensus.rs:201`, `Relays/allium/src/consensus.rs:201`.
- `&data[5..data.len() - SIG_LEN]` runs before any length check, so a vote reply under 69 bytes underflows and panics. The Client copy has the check (`Client/src/consensus.rs:278`).
- A malicious pinned authority, or any impersonator when running unpinned, can use this to drop that authority's vote and force no-quorum failures or the single-authority fallback.
- **Fix:** Add the `data.len() < 5 + SIG_LEN` check.

### 14. Blinded directory index gives no privacy against the authority (Medium)

- **Where:** `hiddenservice.rs:321-337,1311`.
- The index is a hash keyed with `identity_public`, but the descriptor carries `identity_public` in cleartext. The authority stores the real identity of every service and can enumerate them all and link lookups across periods. Anyone who knows an address can compute its index. This contradicts the module's unlinkability goal.

### Latent issues (not reachable in shipped code as far as traced)

15. **Anonymous-relay pinning bypass.** `Relays/allium/src/handshake.rs:1289-1296`, `Client/src/handshake.rs:1447-1461`.
    - With `allow_anonymous_relay=true`, a relay sending zero identity and signature fields skips the pin check, so a man-in-the-middle gets in.
    - Every `CircuitBuilder::new` caller found passes `false`.
    - Remove the flag or make it test-only.
16. **Trust-first-use connections.** `Relays/allium/src/directory.rs:1185,1256` (same in Authority).
    - If `trusted` is `None`, any validly signed relay is accepted as the authority or introducer.
    - The Client CLI blocks this without `--trust-authority` (`helpers.rs:338`).
    - The Relay and Authority binaries were not traced.
17. **Secret-dependent branch in ML-KEM `pke_decrypt`.** `Relays/allium/src/mlkem.rs:285`, `Client/src/mlkem.rs:170-174`.
    - `byte_encode(1, …)` branches on decrypted message bits, a timing leak.
    - A remote timing attack over UDP is impractical, and the rest of decapsulation uses constant-time selects and compares.

## Areas checked and found sound

- **Crypto:**
  - AEAD nonces are random per seal with a 2^32 cap, or a counter that errors at exhaustion.
  - The two directions use separate keys.
  - The RNG is OS-backed.
  - Header MACs use constant-time compares.
  - Signatures use `verify_strict`.
  - Low-order X25519 points are rejected.
  - Identity pinning is enforced after signature checks.
  - The relay's claimed identity is bound into the transcript.
  - The only `unsafe` in the Client binary (`owned_circuit.rs:107`) has correct drop order.
- **Consensus:**
  - Votes verify signatures and enforce key pinning and validity windows.
  - Quorum is required.
  - The client refuses an unpinned authority by default.
  - The authority refuses to start open without `--allow-open-authority`.
- **Secrets:** Key files are created `0600` with `create_new` inside `0700` directories.
- **Exit policy and SSRF:**
  - The resolved IP is re-checked and then used directly, so there is no DNS rebinding gap.
  - The check covers IPv4-mapped IPv6, CGNAT, link-local and reserved ranges.
  - RESOLVE and UDP use the same check.
  - Relay EXTEND blocks private targets.
- **Client SOCKS:**
  - It binds to `127.0.0.1` by default.
  - It never connects directly, and hostnames go to the exit, so there is no DNS leak.
- **Hidden services:**
  - The descriptor signature covers the identity, version flag and intro points.
  - The rendezvous MAC is bound to `intro_secret`.
  - INTRODUCE2 has a replay cache.
- **Parsers:** The `hswire`, `dirwire` and descriptor decoders are bounded, with no panics found.

## Recommended priorities

1. Pin vendored dependencies by commit and checksum, and drop the `curl | tar` instruction (#1).
2. Add sequence numbers and AAD to `HsSession` (#2).
3. Cap and role-check all reassembly and pending-write state on relays, authorities and clients, with total byte budgets and cleanup on circuit close (#5, #6, #7, #9).
4. Run `prune()` periodically and rate-limit publishes and registrations (#8, #10).
5. Validate intro points against the directory on the client, and rotate or vary the middle relay for rendezvous circuits (#3, #4).
6. Fix the vote-length check (#13) and remove or gate the latent flags (#15, #16).

---

## Remediation status (updated 2026-10-01)

| # | Finding | Status | Notes |
|---|---|---|---|
| 13 | Vote-parse panic | **Fixed** (Relays, Authority) + regression test | Client already had the check |
| 9 | Client `pending_write` unbounded | **Fixed** (`Client/src/socksproxy.rs`) | 256 KiB per stream, 64 streams, marker sets and reassembler table capped |
| 6 | Exit per-stream reassemblers unbounded | **Fixed** (Relays and Authority `socksproxy.rs`) | New `StreamReassemblers`: 128 per circuit, 1 MiB per stream, 64 MiB total; live entries never evicted; cleaned on circuit forget |
| 7 | Hidden-service stream-0 reassembly | **Fixed** (Relays and Authority `socksproxy.rs`, `hswire.rs`) | 8 KiB for circuits that have not joined a rendezvous; 1 MiB only when joined; 64 MiB relay-wide; biggest holder evicted at the entry cap |
| 5 | Authority request reassembly | **Fixed** (`Authority/allium/src/dirwire.rs`, `directory.rs`) | Request cap derived from wire constants (about 329 KB, exactly the largest valid HS publish, asserted by a test) instead of 137 MB; table now keyed by full circuit key (also fixes cross-peer fragment mixing); 8 requests per peer; cleanup on circuit forget |
| 8 | HS / relay store exhaustion | **Partly fixed (option B 2026-10-01, tenure-aware eviction 2026-10-02); proof of work not done** | The first fix charged its limits to the middle relay, not the publisher (`11.38-hs-quota-report.md`). Replaced in `Authority/allium/src/hiddenservice.rs` and `directory.rs`: (a) hidden-service publishes are no longer rate limited per peer and no longer charged to a source (the per-peer limiter and `quota_source` are removed; the store keeps its optional per-source quota but the authority does not use it); (b) a full store **evicts instead of refusing**, by tenure (see `11.38-hs-quota-report.md` section 10: expired first, then never-refreshed entries oldest first while they number at least a quarter of the cap, then established entries shortest tenure first), until the new entry fits the 4096-entry cap and the 128 MiB budget; the entry being replaced is never a victim, and a descriptor larger than the whole budget is refused and evicts nothing; (c) accepted lifetime is capped at 2 hours (`MAX_BLINDED_DESCRIPTOR_LIFETIME`, honest services use 1 hour and republish every 20 minutes) instead of 24. Effect: a flood of throwaway identities now degrades service instead of blocking all new services for a day: services refreshed at least once are no longer pushed out by a flood of one-shot identities; a brand-new service is contested until its second publish (about 20 minutes), and newcomer resistance is lower than before (about 0.85 new identities per second rather than 3.4). **Not done:** proof of work (or any per-publish cost), so a sustained flood still costs the attacker nothing; spreading descriptors across relays like Tor. Tests: Authority lib 837 (+14 in total, +8 for tenure): eviction by count and bytes, expired-first, replace-without-evicting, quota release on eviction, lifetime cap, flood degrades but never locks out, and a request-path test that publishes more than the old burst and quota through the same peer; each was checked by mutation (never evicting, newest-first, and charging a source again all fail them). |
| 1 | Vendored dependencies | **Fixed in code; two non-code items open** | Client migrated to published crates.io releases via `cargo vendor` (2026-10-01): patch block removed, `Client/.cargo/config.toml` source replacement, 49 of 50 lockfile entries now carry crates.io checksums, `vendor.sha256` regenerated. AES-GCM (McGrew-Viega TC1/2/4/13/14/16) and SHA-2 known-answer vectors pass on published and old git sources, hardware and soft backends, with identical output fingerprints. `ci-check.sh` now re-vendors from the lockfile and diffs against `vendor/` (tamper test: caught). `actions/checkout` pinned to a commit. Still open: run the GitHub workflow in a real repository; reproducible builds and signed releases (owner decision). See `11.21-migration-report.md` section 8. |
| 2 | Rendezvous session: no replay/reorder/truncation protection | **Fixed** (Client `hiddenservice.rs`, `hsserver.rs`, `hsclient.rs`, `socksproxy.rs`) | Every frame carries a kind byte and sequence number, both bound with the direction into the AEAD's associated data. Strict in-order receive: a replay is dropped, a gap (lost or reordered frame) ends the session, nothing is accepted after the peer's authenticated close. New `seal_close`, `open_frame`, `peer_closed`. Session key label bumped `v2` to `v3`, so old and new peers fail cleanly: **breaking change, upgrade client and service together**. Client relay loop now ends on a clean close or a lost frame instead of ignoring the error. |
| 4 | Client dials intro-point host/port from the descriptor | **Fixed** (`Client/src/bin/allium_cli/hsclient.rs`) | New `pick_intro_point`: an intro point is used only if its `relay_identity` is a live relay in the client's own verified directory that is exit-capable and not behind NAT (the same rule the service applies), and the address dialed is the directory's, never the descriptor's. If none qualifies the client forces one rate-limited directory refresh, then refuses. Only `connect_hidden_service` dials intro points. |
| 10 | Intro registrations evictable; rendezvous slots cloggable | **Mostly fixed** (Relays and Authority `socksproxy.rs`; Client `hsserver.rs`) | Relay: at most 4 intro registrations per circuit; when the table is full a newcomer is admitted only by evicting a registration from a circuit holding strictly more than the newcomer would (a hoarder), otherwise refused; an evicted registration's rate limiters are released too (they used to be orphaned). Pending rendezvous joins carry a timestamp, are capped per circuit, abandoned after 90 s, and a full table refuses a newcomer instead of evicting someone's wait. Service: a rendezvous point may hold at most 8 of the 32 slots, and the wait for the client's join drops from 30 s to 10 s once more than half the slots are in use. Not fixed: an attacker using many circuits or many distinct rendezvous points; that needs a per-introduction cost (proof of work). |
| 15 | Anonymous-relay pinning bypass | **Fixed** (`handshake.rs` in Client, Relays and Authority) | `authenticate_relay` now refuses a relay that presents no identity whenever pins are configured; `allow_anonymous_relay` only takes effect when there is nothing to pin against. The bypass was reproduced first (a pinned client accepted an anonymous relay answering with its own key), then fixed; the new tests fail on the old code. No shipped caller sets the flag, so this was dormant. |
| 16 | Trust-first-use directory and introducer connections | **Verified not live; no code change** | Every Relay CLI path to `dir_round_trip` / `fetch_relay_directory` is behind `require_authority_pin` (hard error unless `--trust-authority`, or the explicit `--allow-unpinned-authority`); the Authority CLI's `None` calls are inside `mod tests`; nothing outside tests calls `register_over_circuit`; `HandshakeClient::new` already refuses to build without pins or `trust_first_use=true`. The existing gate tests pass. Residual: in the library, passing `None` means trust-first-use, which is an API footgun; an explicit `Pinned` / `TrustFirstUse` type would remove it but changes a public signature at about a dozen call sites, so it was not done. |
| 12 | UDP handling holds the global egress mutex across DNS | **Fixed** (Relays `exit.rs`, `socksproxy.rs`) | `handle_datagram` is split into three phases like the TCP `connect` already was: a short locked phase (policy check, snapshot), the DNS resolve and resolved-address policy/rate-limit checks with **no lock held**, then a short locked phase that opens or reuses the association and sends. New `Egress::handle_datagram_shared` is what `serve_datagram` now calls. Because the lock no longer serialises resolves, one circuit's concurrent unlocked resolves are bounded (`MAX_INFLIGHT_CONNECTS_PER_CIRCUIT`, shared with TCP connects; excess datagrams are silently dropped) and always released. The association is looked up after the resolve, so concurrent datagrams on one association share it. |
| 17 | Secret-dependent branch in ML-KEM `pke_decrypt` | **Fixed** (`mlkem.rs` in Client, Relays and Authority) | `byte_encode` (Client: `write_bits`) packed the decrypted message with `if bit == 1 { out \|= .. }`. Confirmed in the Relays release build before the fix: the compiled function contained `bt` + `jae` skipping the `or` for each bit. Now each bit is OR-ed in unconditionally, so control flow and memory writes no longer depend on the secret. A scan of the release assembly after the fix finds no bit-test-then-jump site in any ML-KEM function in any of the three crates, and the Relays `byte_encode` has only length/bounds/loop jumps. Output is unchanged: tests compare it with a copy of the old implementation for every ML-KEM width and edge pattern, and the existing cross-implementation known-answer tests pass. |
| 11 | Pre-auth CREATE fragment starvation | **Fixed 2026-10-02** (first-fragment cookie check in Relays and Authority `handshake.rs`, `createfrag.rs`, `relay.rs`); the per-source limits below stay as defence in depth | The reassembly table now (a) never evicts an entry that already has 2+ chunks, (b) charges entries to a source (/24 IPv4, /48 IPv6) and lets one source hold at most 16, replacing only its own oldest beyond that, (c) when full, evicts the oldest single-chunk entry of the source holding the most entries (not the globally oldest), (d) refuses a newcomer only if every entry is part-way through, and (e) holds 1024 entries instead of 256. **Fixed (2026-10-02):** a relay now checks the return-routability cookie on the *first fragment*, before storing anything. The cookie is the existing 16-byte HMAC of the sender's IP and a 300 s window, at a fixed offset (`CREATE_COOKIE_OFFSET`) in the first chunk, so **no wire change** was needed. A first fragment without a valid cookie for its sender gets a `CREATE_CHALLENGE` and no table entry; a fragment other than the first with no entry to join is dropped; challenges share one global budget (`ChallengeBudget`, 2000/s, burst 4000, about 19 Mbit/s of full cells) so a relay cannot bounce much traffic at forged addresses, and the budget is a single counter on purpose (a per-address limiter would itself grow by one entry per forged address). Relay-side only and backward compatible: clients are unchanged, an old client handles the earlier challenge exactly as it handled the later one (verified with the v11.41 client binary against patched relays and authority). Relays that have not been upgraded are still exposed. Tests: 12 new in each crate (Relays 819, Authority 849), including a flood of forged first fragments that cannot push out a handshake in progress; five mutations (gate off, later fragments starting entries, no budget, cookie not bound to the address, challenge dropped) each fail them. See the notes on #11 below. |
| 3 | Hidden-service guard discovery via a client-chosen rendezvous point | **Fixed in the Client** (`Client/src/bin/allium_cli/vanguards.rs`, `hsserver.rs`, `args.rs`) | Every circuit the service builds to a relay it does not control, introduction circuits and each rendezvous circuit, now goes **guard, layer-2 vanguard, layer-3 vanguard, far end** (4 hops). Layer 2 is up to 4 relays, each kept a random 2-4 days (mean 3); layer 3 is up to 8 relays, each kept a random 30-90 minutes (mean 1 hour); each circuit picks one relay uniformly from each layer. The layers are saved to disk (`vanguards.state` in `--hidden-service-dir`, else beside `--state-file`, mode 0600 in a 0700 directory), so a restart does not re-draw them; the guard is the service's existing persisted guard. No relay is in both layers or is the guard or target, relays behind NAT are never used, members of a layer prefer different /16 networks, and no two hops of a path share a /16. Expired or departed relays are replaced; relays that have not expired are never touched. In a small network the layer sizes shrink; if no valid pair exists the service **refuses** the circuit unless `--allow-short-rendezvous` is passed, which falls back to guard, middle, target. Cost: one more hop on intro circuits (86 bytes less user data per cell at four hops). An attacker must now be chosen into the small, slowly turning layer-3 set to see layer 2, and into the layer-2 set (days) to approach the guard, instead of getting a fresh draw on every circuit. |
| 14 | Blinded directory index gives no privacy against the authority | **Fixed in code; outside cryptographic review still advisable** (`Client/src/hsblind.rs`, `dirwire.rs`, `hsclient.rs`, `hsserver.rs`; `Authority/allium/src/hiddenservice.rs`, `dirwire.rs`, `directory.rs`) | Tor-v3-style key blinding. The authority now indexes a descriptor by a per-period blinded key A' = h*A, never by the service identity, and stores only (A', period, window, salt, ciphertext, signature). The inner descriptor (identity, introduction points, client-auth data) is encrypted under a key derived from the address, so only someone who knows the address can read it. The outer signature is made with the blinded private key and checked by the authority; the client re-derives A' itself, so an authority cannot swap in another service's record. Clean break: authority refuses the old publish, new message types 20-23. |

Notes:
- The Relays crate's own `AuthorityService` and `DirReassembler` were deliberately not changed: the relay CLI does not use that service, and `DirReassembler` is only used there on the client-side reply path, where the large cap is correct.
- Relays and Authority copies of these files differ, so each crate was patched separately and the edits were checked against that crate's own code (Authority needed different imports).
- Tests: Client 427 (+3), Relays 773 (+12), Authority 788 lib tests (+27 over the 761 measured after #13: 12 for #6/#7, 2 for the request cap, 5 for the request table, 3 for the #8 maintenance, 4 for the store quota, 1 for `quota_source`). Several fixes were checked by disabling the bound and confirming the tests fail. That check found two of the tests compared against the constant under test; they were changed to assert the intended limit as a literal.
- Not verified: behaviour under real network load, and the effect of the new limits on large legitimate hidden-service publishes beyond the unit tests.

Notes on #2:
- Only the Client's `HsSession` is live between a client and a service. The older `HsSession` in the Relays and Authority crates (key label `v1`, a different protocol) is not used outside comments and was not changed.
- A forged frame cannot force a fatal error: the tag is checked before the sequence number is judged, so only an authentic out-of-order frame counts as a gap.
- Not verified: behaviour over a real lossy network, and interoperability with any peer not built from this tree. A lost frame now ends the session where it previously left a silent hole; that is intended, but it means a very lossy path will see more session ends.

Notes on #4:
- The new check has unit tests (outsider rejected, directory address used, hostile point among honest ones never chosen, role/NAT/expiry rules, empty list). The decision inside `connect_hidden_service` (cached directory, then exactly one forced refresh, then refusal) was extracted as `choose_intro_point` (2026-10-02) and has 6 tests with a counting refresh: a vouched point in the cache costs no refresh; an unseen relay gets exactly one refresh and the refreshed directory's address is dialed, never the descriptor's; refusal after one refresh; a rate-limited refresh that hands back the same directory still refuses; a failed refresh is returned as is; no intro points. Checked by mutation (never refreshing, always refreshing first, and dialing the descriptor's address each fail tests). Still untested: the live circuit and INTRODUCE1 exchange that follow (covered only by `e2e-loopback.sh`).
- Not changed: the intro hop's post-quantum key. The service passes the intro relay's `pq_kem_public` when it builds its own intro circuit; the client's intro circuit does not add one (only the rendezvous hop does). With the directory entry now in hand this could be added, but it changes the handshake the client offers, so it was left as a separate decision.
- A relay the client's cached directory has not yet seen is skipped until the one forced refresh; a descriptor whose intro points are all newer than the directory the client can fetch will be refused.

Notes on #10:
- Relays and Authority had identical code for these handlers, and the same patch (with the same tests) was applied to both; each was built and tested separately.
- Honest services are unaffected: each registers one key per intro circuit and joins one cookie per rendezvous circuit, well under the new caps.
- Residual risk: an attacker with about 4096 circuits to one relay, each holding a single registration, still fills the intro table; with every holder equal, nobody is evicted and newcomers are refused. Existing registrations keep working. Per-source limits are not possible here, because the intro relay sees the service's *middle relay* as the peer, not the service.
- The service-side change: the slot accounting and the wait policy were unit-tested; the two call sites were not. On 2026-10-02 the introduction loop's decision was extracted as `admit_introduction` (directory check, then slot, returning the directory's descriptor and a guard) and the wait choice as `peer_wait_for`, with 6 tests: an admitted relay is dialed at the directory's address and frees its slot on drop; unlisted relays are refused 200 times and hold no slot; non-exit and NAT relays are refused; the directory is checked before the slots; one relay named repeatedly is stopped at its share while honest relays still get in, and its share returns when its waits end; the wait drops from 30 s to 10 s as real slots pass half full and recovers as they free. Checked by mutation (slot before directory, no exit/NAT filter, one shared slot key, wait ignoring the live count, and a slot leak each fail tests). Not covered: the spawned thread and live circuits themselves (the end-to-end script runs one service, not a flood of introductions).
- The 10 s shortened wait could drop an honest client on a very slow path while the service is under load; this is the intended trade-off.

Notes on #12:
- The Authority crate's `exit.rs` is an older copy: its `Egress::connect` still takes `&mut self` and holds the lock across the resolve and TCP handshake, and its `handle_datagram` is the old form. It was left unchanged because nothing in the Authority binary uses `SocksExit` or `Egress` (the only `SocksExit::install` there is inside a test). If that crate is ever wired up as an exit it needs the same changes, TCP included.
- Only matters when `--allow-udp-ports` is set (default empty), and only with a policy or rate limiter configured (the resolve is skipped otherwise).
- A refused datagram no longer renews its association's lease (previously the lease was renewed before the policy check). This is the safer direction; no test depended on it.
- The unlocked path is unit-tested with a resolver that blocks until released; it has not been exercised against a real slow nameserver.

Notes on #17:
- Checked in the release assembly (x86_64, this rustc) rather than assumed. The ML-KEM functions contain **no** `div`/`idiv` instructions (the constant `rem_euclid(q)` calls are compiled to multiplications), and `ntt`/`intt` contain only loop-bound, array-bound and one-time-table-init jumps, none on secret data. So the only data-dependent branch was the one fixed here. This is a property of that compiler and target: a debug build (opt-level 0), another target, or a future compiler version could differ.
- The Authority crate's `mlkem.rs` is the same code as Relays; it was fixed and scanned separately.
- Not addressed: cache-timing and other microarchitectural channels, and the rest of the hand-written implementation have not been audited for constant-time behaviour beyond the above. A remote timing attack over UDP was already judged impractical.

Notes on #11:
- The first design considered, "refuse new first fragments when the table is full", was rejected: against a modest flood it is worse than evicting. An honest handshake's fragments arrive back to back, so under the old evict-oldest rule it is only lost if hundreds of forged fragments land in the gap between them; refusing when full would instead let about 170 forged packets per second keep the table full and turn away every honest handshake for as long as the flood lasts.
- The two main protections each suffice alone against a flood from one network (the per-source cap, or evicting from the heaviest source); both are kept as defence in depth and each has its own test that fails without it. Reverting both, plus allowing part-way entries to be evicted, makes the single-network flood test fail.
- `Relays` and `Authority` `createfrag.rs` are identical and were patched together. The Client's copy has a different API and nothing in the Client receives CREATE fragments, so it was not changed.
- The 10 s fragment time-to-live was left as is; the `ExtendReassembler` (onion-wrapped, over an already-authenticated circuit) takes no source and is only affected by the "never evict a part-way entry" rule.
- Not measured: how much forged traffic it takes to starve the table on a real relay.

Notes on #11, the first-fragment cookie (2026-10-02):
- The cookie machinery already existed (`require_return_routability`, on by default in the Relays and Authority CLIs, `cookie_for`, `CREATE_CHALLENGE`, a client that retries with the cookie). The gap was only the order: the cookie was checked after reassembly, so the table filled first. The fix is `HandshakeRelay::admit_first_fragment` plus `RelayNode::handle_create_fragment`, and `CreateReassembler::push_gated`.
- **Today's legitimate traffic never needs the table.** A hybrid CREATE is 1166 bytes and 1182 with its link token, which fits in one cell, so a client's direct CREATE is one fragment (count 1, completes at once) and a relay's EXTEND sends one plain CREATE cell. Only forged messages with a fragment count of 2 or more ever hold a table entry, so the gate cannot affect an honest flow. It is applied to every first fragment, so a single-fragment CREATE without a cookie is now also challenged before the per-address CREATE rate limiter is charged.
- A fragment of an attempt that arrives before its first fragment (reordering) is dropped, and the sender retries; not measured on a real network.
- **Found, not fixed:** `RelayNode::handle_create` (a classical, non-fragmented CREATE cell) still charges the per-address `RateLimiter` before the cookie is checked. That limiter keeps one bucket per distinct source address and clears them only every `idle_ttl` seconds, so a flood of forged-source CREATE cells grows it by one bucket per forged address between clears (about 100 bytes each). Moving the cookie check ahead of the limiter, as done for fragments, would close it.
- The Client was not changed. Mixed networks work in both directions; only upgraded relays and authorities are protected.

Notes on #3 step 1:
- The flag is a command-line option only; there is no config-file (`alliumrc`) key for it yet.
- The extra hop is drawn from the directory snapshot the service took at start-up, the same snapshot it already uses to validate rendezvous points; it is not refreshed during a run.
- In a very small network (fewer than a few relays outside the guard, middle and rendezvous point, or all in the same /16) every rendezvous will be refused until more relays exist or `--allow-short-rendezvous` is passed. This is deliberate (fail closed), and the error message says so.
- Intro circuits are unchanged: the service chooses its intro relays itself, so the adjacent-middle leak there is to a relay it picked.
- Tested: the selection and refusal policy, the pinning and flag parsing. Not tested: building a real four-hop circuit end to end, which needs live relays.

Notes on #3 step 2 (vanguards):
- The set sizes (4 and 8) and lifetimes (about 3 days and 1 hour) are the defaults proposed to the user and are constants in `vanguards.rs`; they are not configurable at run time. They follow Tor's vanguard design in shape but are not a copy of its parameters or its selection weighting (this network has no bandwidth weights or relay flags beyond role and NAT).
- Without `--state-file` the guard is picked afresh on every start, and without `--hidden-service-dir` or `--state-file` the layers are held in memory only; the service prints a note in both cases, because an attacker then gets a fresh draw after every restart.
- The layers are drawn from the directory the service holds: a cached copy (refreshed periodically) is used for rendezvous circuits, falling back to the snapshot taken at start-up; intro circuits are built at start-up from that snapshot. A relay is only dropped from a layer when it disappears from the directory in use or expires.
- Not covered: the *client* side of a hidden-service connection (its own circuits are unchanged), the service's own guard being compromised or watched, timing and traffic-analysis attacks, and any limit on how often a client can force a new rendezvous circuit beyond the existing slot limits. The intro relay and far-end relay of each circuit are still chosen as before.
- A live four-hop service circuit was not built end to end (needs live relays); the layer logic, persistence and path planning are unit-tested, including a test that 1000 circuits touch at most 4 layer-2 and 8 layer-3 relays.

Notes on #14:
- Design: `h = SHA-512("allium-hs-blind-v3" || A || period || period_len)` clamped and reduced mod L; `A' = h*A`; signing uses the blinded expanded key (ed25519-dalek `hazmat`). The body is sealed with HKDF-SHA256 (from A, salt and A', period) and ChaCha20-Poly1305. Signing payload is byte-identical in the Client and the Authority (tested). The Client's blinding was cross-checked against an independent Python implementation, including an exact signature match.
- The service publishes only the current period (publishing two would let the authority link the two blinded keys). The client tries the current, the next, then the previous period, and tolerates 300 s of clock skew.
- Authority limits: an entry cap and a byte budget (a full store evicts by tenure instead of refusing: expired, then never-refreshed, then the shortest-tenured established entries), a 2-hour lifetime cap, period checks, newer replaces older. The per-source quota and per-peer rate limit described in earlier versions of this note were removed (11.38): they were charged to the middle relay, not the publisher.
- Breaking change: services, clients and the authority must be upgraded together. The authority refuses an old (v2) publish with an "upgrade" message.
- Found only by running real processes: HS3 message types 10-13 collided with the consensus VOTE types, so the authority answered a publish with a signed vote. Renumbered to 20-23, with a test that every ALDR message type is distinct. Also found by the real run: (a) `allium service` had no way to keep its guard (it used the client-only `--state-file`), so the service now keeps it in `--hidden-service-dir`; (b) the vanguard layers could pick an EXIT relay as a middle hop, which can never extend a circuit, so intro/rendezvous circuits failed. Vanguards now use only guard/middle-capable relays (`can_extend`), and exits found in old saved state are dropped.
- Real end-to-end run (authority, 1 guard, 3 middles, 3 exits, a local web server, the service and the client, all real binaries on loopback): the service registered 3 introduction points, published a blinded descriptor, the client fetched and decrypted it, built the rendezvous, and received the HTTP response. A never-published address is refused cleanly. This was a single-machine run with relays on separate 127.x networks; it is not a test of real network conditions.
- Honest limits: anyone who knows the address can read the descriptor (client authorization is the layer that hides the introduction points from them); the authority can still see timing and source address of publishes and fetches, so correlation across periods by a determined authority is reduced, not eliminated; the Authority's publish rate limit and hourly cadence are unchanged; the old v2 hidden-service code is left in the tree but unwired; the Relays crate is unchanged. No outside cryptographic review has been done, and one is advisable before relying on this.
- Tests: Client 470 + 171 + 2, Relays 797 + 37, Authority 819 + 27; `./ci-check.sh` passes. Mutation checks on the blinding, the lookup logic, the publish request, and the vanguard filter were each caught by a test.

Notes on the large-download stall (found by the v11.20 vs v11.32 throughput test, not one of the numbered findings):
- Symptom: through a real circuit, any download from a fast origin stopped after about 1.9 MB (identical in v11.20, so not caused by the security fixes).
- Cause: `Egress::pump_stream` (`Relays/allium/src/exit.rs`) closed the stream on the first refusal from `emit`. `emit` refuses once 64 chunks are in flight for the stream (`MAX_INFLIGHT_BACKWARD_CHUNKS_PER_STREAM`), which a fast origin reaches within milliseconds. The exit's acks and send window were working normally (checked by instrumenting a scratch copy).
- Fix: a refusal now pauses the read (`emit_with_backpressure`, retry every 5 ms) and the stream is closed only if the return path makes no room for 30 s. The end-of-stream marker gets the same patience. The memory bound is unchanged.
- Tests: 4 new (waits out a refusal; gives up only after the full wait; a 3 MiB fast origin into a slow return path arrives complete, in order, with its end marker; a dead return path still closes the stream). Reverting the wait makes 3 of them fail.
- Result on a loopback network (one machine, 1 guard/1 middle/1 exit): before, 1.9 MB then nothing; after, 26 MB in 60 s (about 430 KB/s) and 66 MB in 150 s with `--no-congestion`, still running when the test time ended. Loopback figures are not internet speeds.
- The Authority crate's `exit.rs` is an older copy with no in-flight cap or refusal, so it does not have this bug and was not changed.
- Not fixed / not measured: steady throughput stays near 0.3-0.45 MB/s on loopback (return-path pacing and single-threaded relays); no test on a real WAN with packet loss.

Notes on download throughput (found by the v11.20 vs v11.32 throughput test; two separate causes):
- Client, send jitter on acks (`Client/src/circuit.rs`, `bin/allium_cli/transport.rs`): every cell the client sent waited a random 0-50 ms (`DEFAULT_SEND_JITTER`, a timing-privacy feature), including the ack for each 8 KB received. Acks are sent from the thread that reads incoming cells, so each one stopped all reading: downloads were capped near 0.4 MB/s and the client's UDP receive buffer overflowed. New `CircuitBuilder::send_unjittered`; `send_ack` uses it. All other sends keep their jitter. Privacy trade-off, accepted: an ack leaves right after the data it acknowledges arrived, which an observer at the guard already sees, so jitter there hid very little. Not changed: uploads still wait out the jitter on every cell, which caps them near 40 KB/s; jittering only the first cell of a burst would fix that but changes the timing-privacy design and needs a separate decision.
- Relays and Authority, unbounded ack-tracker gap (`allium/src/reliability.rs`, `AckTracker::receive`): the per-circuit tracker expects sequence 0 first, but the first cell a relay sees on a real circuit is 1 (guard, middle) or 2 (exit). Seq 0 never arrives, so every later cell was held in `pending` (up to 1M), and `current()` walked that set on every cell. Per-cell cost grew with the circuit's age: three 100 MB downloads on one circuit ran at 14, 6 and 3.6 MB/s with all relays at 100% CPU. A single lost UDP cell would do the same. Now a gap is declared lost once more than 256 (`MAX_HELD_BEFORE_GAP_LOST`, twice the SACK window) later cells are held. The tracker's output is only used for statistics (the acks it computes are not sent), so no delivery behaviour changes. Found with a gdb stack sample of a relay (all samples in `AckTracker::maybe_ack -> current -> ReassemblyBuffer::held`).
- Tests: 2 client (send_unjittered does not wait while send() still does; transport acks are not delayed but other sends still are) and 3 per relay crate (start mismatch, one lost cell, in-window reordering still not treated as loss). Reverting either fix makes its tests fail (the reverted ack-tracker run took 15 s instead of 0.04 s). Client 472 + 172 + 2, Relays 804 + 37, Authority 822 + 27; `./ci-check.sh` passes.
- Result (loopback, 1 guard / 1 middle / 1 exit, one worker each, one machine): v11.20 stopped at 1.9 MB; before these two fixes about 0.4 MB/s; after, five consecutive 100 MB downloads on one circuit at 29.7, 30.6, 31.8, 33.9 and 30.6 MB/s. Loopback figures are not internet speeds.
- Not fixed / not measured: the Client's own `reliability.rs` (a separate `AckTracker` used by `stream.rs`) was not checked for the same pattern; uploads still capped by per-cell jitter; no test on a real WAN with loss; the relays' multi-worker mode (the test forced one worker).

Notes on relay worker count (found while checking the throughput work in the relays' default configuration):
- Problem: `allium-relay-cli` started one shard worker per CPU core by default. Its own source documents that with more than one worker, replies to anything the relay itself dials (EXTEND to the next hop, directory refresh) are delivered to one fixed worker, so most of them are lost. Measured on a 16-core host with the default: no relay could refresh its directory from the authority (20+ failures per run), the guard refused EXTENDs because no directory was loaded, and a client could not build a circuit (0 bytes, 3 of 3 attempts). The earlier throughput numbers had all been taken with `ALLIUM_RELAY_WORKERS=1`, which hid this. Present since before v11.20.
- Fix (`Relays/allium-relay-cli/src/main.rs`): the default is now 1 worker (`worker_count_from`). `ALLIUM_RELAY_WORKERS=N` still works and now prints a warning that circuits and directory refreshes through that relay will mostly fail. Invalid values mean 1.
- Result (loopback, nothing set in the environment): three 100 MB downloads at 29.7, 33.1 and 32.0 MB/s.
- Test: `a_relay_runs_one_worker_unless_told_otherwise` (reverting the default to per-core makes it fail). Relays 804 + 38; `./ci-check.sh` passes.
- Cost: a relay now uses one core. One worker moved about 30 MB/s on loopback (it ran at 100% of a core), so a busy relay will be CPU-bound sooner than before.
- Not done: the proper fix is a private outbound socket per worker so replies return to the worker that sent the request. That is a change to the relay's socket handling and needs its own design and tests; until then multi-core is opt-in and known broken. The Client and Authority CLIs do not use worker sharding (checked by search).

Notes on the end-to-end script (`e2e-loopback.sh`, run with `./e2e-loopback.sh --build`, or `RUN_E2E=1 ./ci-check.sh`):
- What it does: starts an authority, 1 guard, 3 middles, 3 exits, a web server, a hidden service and a SOCKS client on loopback, all real release binaries with default relay settings (`ALLIUM_RELAY_WORKERS` is deliberately unset), then checks (1) a hidden service publishes, a client fetches, decrypts and gets the page through a rendezvous, (2) an unpublished address is refused cleanly, (3) a 64 MB download through a normal circuit completes in full at or above a floor (default 5 MB/s; loopback gives about 30), (4) a second download on the same circuit is at least half as fast as the first. About one minute. Exit status 0 pass, 1 check failed, 2 could not run. Ports start at `BASE_PORT` (default 19000); `KEEP_DIR=1` keeps the logs.
- It was checked by putting each earlier bug back one at a time, and it failed every time: acks delayed by jitter (0.4 MB/s, under the floor); the unbounded ack-tracker gap (runs 18 then 8.7 MB/s, caught only by check 4); per-core default workers (service never published, 0 bytes); stream closed on the first refusal (3.6 MB of 64 MB). Two weaknesses found and fixed while doing this: check 4 passed when both runs were 0, and cleanup now also kills anything started from the run's directory.
- Limits: loopback on one machine, so it says nothing about real networks or packet loss; the floor is a regression guard, not a benchmark; it does not run the unit test suites (that is still `cargo test` and `./ci-check.sh`); the multi-worker relay mode is not exercised (it is known broken, see the worker-count note).

## Later operational findings (2026-10-02)

**Guard-observation history was memory-only (fixed).** A relay must have been seen for 6 hours (`MIN_GUARD_OBSERVATION_AGE_SECS`) before an unpinned route may use it as a guard, but the record of when each relay was first seen lived only in the process. A one-shot `allium service` exits on the "none has been observed" error, so on a young network it failed on every start and waiting could never help. Fix (Client only): with a state file (a client's `--state-file`; for a service, the one inside `--hidden-service-dir`) the history is also written to `<state file>.guard-history` (0600, atomic, at most 4096 entries; a damaged file can only lose entries, future times are clamped, the earliest time wins), written even when the run is about to fail. New flag `--min-guard-age SECONDS` (client and service; default 21600; 0 turns the wait off for a test network you run, with a warning). The route error now says what to do. Tests: 10 unit tests plus `e2e-guard-history.sh` (first start refused and history saved; the same service publishes once the history is 7 hours old; `--min-guard-age 0` publishes at once; a fresh default start still refuses). Not covered: the live behaviour on the real network.

**Vote/descriptor fetch race (found, NOT fixed).** A client fetches the signed vote (descriptor digests) and then the descriptors, and keeps only descriptors whose digest the vote lists. A relay that republishes between the two fetches has a new digest and is dropped from that fetch, so a fetch can return a shortened relay list (and a service can then fail with "no live exit-capable relay"). Measured on a 13-relay loopback network: relays republishing every 20 s gave 13 relays in 10 of 12 fetches and 9 or 11 in the other two; at 600 s all 12 of 12 gave 13. Real relays default to 1200 s, so it is much rarer there, but it is real and it also made `e2e-guard-history.sh` flaky until its relays were moved to 600 s. Possible fixes (none done): fetch the vote and descriptors in one exchange, retry the pair when many descriptors fail to match, or let the vote list match any recent digest of a relay.

**`e2e-loopback.sh` flakiness (2026-10-02).** After the Client changes of that day the script failed on about 3 of 8 runs, each time in a different check (a service without a valid vanguard pair on a 7-relay network, a SOCKS circuit to the exit timing out, an unpublished address not refused as expected). The first was fixed by adding 6 relays (13 in total). The other two involve a directory fetch and are consistent with the vote/descriptor race above, which 13 relays republishing every 20 s made likely; with the relays at 600 s the script passed 5 of 5 runs that started. One further run could not start ("relay m7 never published to the authority"); its logs were lost, so the cause is unknown (nothing else was holding the port afterwards), and the scripts now keep their logs in that case. This is evidence, not proof, that the failures were the harness and not the product: no run was made with the pre-change Client for comparison.

**Test runs wrote to the operator's real `~/.allium` (found and fixed 2026-10-02).** The three `e2e-*.sh` scripts and my ad-hoc probe scripts ran the client without `--state-file`, whose default is `~/.allium/state`, so every run wrote a test guard into the real home directory: it overwrote the persisted guard in `state` (left pointing at a loopback relay, `127.10.0.1:29010`) and added about 230 test relays' identities to `state.guard-history`. Found when the history file turned out to hold far more than the operator's 3 real relays. Remedy: the scripts now `export HOME="$W/home"` (inside the throw-away work directory); a run of `e2e-loopback.sh` was checked to leave `~/.allium` byte-identical. The operator's `state` file (the loopback pin) was removed and `state.guard-history` was cut back to the 3 real entries, with copies of both kept. The operator's earlier persisted guard, if there was one, was overwritten before this was noticed and cannot be recovered.

**Relay start-up: first publish sometimes times out (found 2026-10-02, cause not found).** When 13 relays start together on loopback, about 2 in 100 relay starts fail their first publish to the authority ("guard handshake with authority timed out on all 2 attempt(s)"). Measured over 10 start-ups of 13 relays each: the v11.41 relays and authority missed 4 relays (3 runs affected), the 2026-10-02 build with the #11 change missed 2 (2 runs), so #11 does not make it worse. With the relays' 600 s republish interval a miss is not retried for ten minutes, which made the end-to-end scripts fail with "relay mN never published to the authority". The three `e2e-*.sh` scripts now restart a relay once if its first publish has not landed after 25 s (the restart path was checked by killing a relay on purpose). Why the first handshake with the authority is lost about 2% of the time is not known.

**Sporadic extend timeouts under load, and the #11 comparison (2026-10-02).** In the 24-service load test (every service's circuits go through one guard and one middle relay) a service occasionally publishes nothing because its circuit gets through the guard and the extend to the middle then gets no EXTENDED reply twice ("no EXTENDED reply for hop \"middle\" ... within 5s"). The same signature appeared once earlier the same day, before the #11 change, in a SOCKS circuit to an exit. Because #11 touches relays, the load test was run against the old (v11.41) relays and authority and the new build, alternating: at 24 services old 4 of 4 runs perfect, new 4 of 6 runs perfect (one run published 23 and one 21 of 24); at 48 services old 3 of 3 and new 3 of 3 perfect. Counting every comparison run the new build was imperfect in 2 of 9 and the old in 0 of 7, which is not a meaningful difference at these numbers, and doubling the load did not make the new build fail. A plain extend sends a plain CREATE cell, which the #11 change does not touch, and on the client-to-guard path it does strictly less work, so no mechanism was found for #11 to cause it. Not established: the cause of the timeouts (a count of kernel UDP receive-buffer drops across one run was zero, so the obvious guess was not confirmed), and whether the new build is slightly worse. `e2e-hs-publish-load.sh` now uses the 600 s relay interval like the other scripts; with it 2 of 2 runs published 24 of 24.

