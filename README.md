# Allium

An onion-routing network over **UDP**, written in Rust.

A client builds a three-hop circuit (guard → middle → exit) and opens a local SOCKS5 proxy. Any application pointed at it reaches the internet through the exit, and no single relay knows both who you are and where you are going. The same client can also host a `.allium` hidden service in front of a local server.

```
 Client ──UDP──▶ Guard ──UDP──▶ Middle ──UDP──▶ Exit ──TCP──▶ Internet
   │                                              ▲
   └── SOCKS5 on 127.0.0.1:9050                   │
                                                  │
                     ┌────────────────────┐       │
   relays publish →  │ Directory authority│ ← clients fetch the relay list
                     └────────────────────┘   and hidden-service descriptors
```

> **Status: experimental.** Allium is an independent design, not a Tor implementation, and has had no outside cryptographic review. Do not rely on it where your safety depends on anonymity. See [Security](#security).

## Components

| Component | Binary | Source |
|---|---|---|
| Directory authority | `allium-authority-cli authority` | `Authority/` |
| Relays | `allium-relay-cli guard\|middle\|exit` | `Relays/` |
| Client (SOCKS5 proxy) | `allium client` | `Client/` |
| Hidden service | `allium service` | `Client/` |
| Echo server (testing) | `allium echo` | `Client/` |

## Quick start: a local test network

You need Rust 1.85 or newer and `curl`.

```bash
./build.sh all --release     # verifies vendor/ first, then builds all three crates
./testnet/start.sh           # authority + guard + 3 middles + 2 exits + SOCKS client, all on loopback
curl --socks5-hostname 127.0.0.1:9050 http://example.com
./testnet/stop.sh
```

`testnet/start.sh` waits for every node to publish to the authority, then starts the client. It uses demo settings (`--allow-open-authority`, `--allow-unpinned-authority`, `--min-guard-age 0`); see the note under [Using a real network](#using-a-real-network). Logs and identity keys go in `testnet/logs/` and `testnet/keys/` and are git-ignored.

Always use the proxy's hostname mode (`curl --socks5-hostname …`, or "Proxy DNS when using SOCKS v5" in Firefox) so names are resolved at the exit and not on your machine.

## Features

- **UDP transport** end to end: fixed-size 1192-byte cells, per-hop keyed sequence-number masking, cell-level reliability and congestion control.
- **Encrypted layer headers.** The next relay and the final destination travel inside each hop's AEAD layer, so a tap between two relays sees only sequence numbers, lengths and ciphertext.
- **Hybrid post-quantum handshake**: X25519 plus ML-KEM-768, with `--require-pq` to refuse any hop that offers classical-only.
- **Pinned identities.** Clients pin the directory authority's Ed25519 key with `--trust-authority`, and relay identities come from the authority's signed votes.
- **Guard history.** A new relay cannot claim the guard role on day one; a client only accepts a guard it has watched for `--min-guard-age` (default 6 hours).
- **Stream isolation** on by default: one circuit per first-party site. SOCKS5 username/password credentials (any values) put an application's traffic on circuits of its own.
- **Hidden services** with blinded, encrypted descriptors, introduction and rendezvous points, vanguards, and optional client authorization.
- **Exit policy** with port allow-lists and a block on private, loopback and link-local addresses that survives DNS rebinding and IP-notation tricks.
- **Flood-resistant directory authority**: per-subnet publish rate limits, a per-subnet live-relay cap, and a global descriptor cap with refresh-aware eviction.
- **Reproducible dependencies.** Every crate the client builds against is vendored and hash-pinned, and `verify-vendor.sh` runs before `cargo` does.

## Using a real network

Run an authority and relays on machines that can reach each other over UDP. Open the **UDP** ports you choose. Each relay needs a public address, because the host in `--bind` is the address it publishes.

```bash
# authority (prints its identity key on startup)
./allium-authority-cli authority --bind 0.0.0.0:9000 \
  --identity-file keys/authority.key --allow-open-authority

# a relay (guard | middle | exit)
./allium-relay-cli guard --bind 203.0.113.10:9001 --identity-file keys/guard.key \
  --authority 203.0.113.10:9000 --trust-authority <authority identity, 64 hex chars>

# the client
./allium client --authority 203.0.113.10:9000 --trust-authority <authority identity, 64 hex chars>
```

Then point any SOCKS5-capable program at `127.0.0.1:9050`. To keep two applications apart, give each its own proxy credentials:

```bash
curl --socks5-hostname 'app1:x@127.0.0.1:9050' https://example.org
curl --socks5-hostname 'app2:x@127.0.0.1:9050' https://example.org   # separate circuit
```

`--allow-open-authority` accepts descriptors from any relay with any self-made identity. Use `--authorities HEX,HEX,…` to allow-list relay identities instead. The relay and authority binaries print their flags with `-h`. The client has no `-h`; its flags are parsed in `Client/src/bin/allium_cli/args.rs`.

## Building

```bash
./build.sh all --release              # or: client | relays | authority
```

`build.sh` verifies `vendor/` against `vendor.sha256` *before* cargo runs, then builds with `--locked`. Binaries land in:

- `Client/target/release/allium`
- `Relays/target/release/allium-relay-cli`
- `Authority/target/release/allium-authority-cli`

## Testing

```bash
(cd Client && cargo test --release)      # likewise Relays/ and Authority/
./e2e-loopback.sh                        # authority, relays, hidden service, SOCKS client, throughput
./e2e-guard-history.sh                   # guard-age policy end to end
./e2e-hs-publish-load.sh                 # 24 hidden services publishing through one middle
./ci-check.sh                            # vendor check, re-vendor diff, locked builds, cargo audit, cargo deny
```

Each crate also has `tests/fuzz_decoders.rs`: a dependency-free fuzz test that feeds random, mutated and truncated bytes to every wire decoder (cells, fragments, directory, hidden-service, SOCKS and handshake messages) and requires that none of them panics. Raise the iteration count with `ALLIUM_FUZZ_ITERS=1000000 cargo test --release --test fuzz_decoders`. It is not coverage-guided, so it will miss bugs that `cargo fuzz` would find.

## Memory safety

- `Authority/` and `Relays/` use `#![forbid(unsafe_code)]`: any `unsafe` there is a compile error.
- `Client/` has three remaining `unsafe { libc::… }` calls in its CLI binary (`signal` in `signals.rs`, `setsockopt` in `helpers.rs`, `poll` in `transport.rs`). They are plain FFI calls; removing them needs a crate such as `rustix`, which is not yet vendored.
- Dependencies are not `unsafe`-free; the vendored crypto crates use it.

## Security

Memory safety is not the same as security. Allium has had **no outside cryptographic review**.

- `report 11.20.md` and `11.20-recom.md` list findings and proposed fixes from an internal review; `11.21-migration-report.md` and `11.38-hs-quota-report.md` cover later work. Check them for what is still open before relying on any property above.
- The demo settings in `testnet/` (`--allow-open-authority`, `--allow-unpinned-authority`, `--min-guard-age 0`) remove protections on purpose and are only for a local test network.
- Supply chain: `ci-check.sh` runs `cargo audit` and `cargo deny` against all three crates, and `.github/workflows/ci.yml` runs it on every push.

## Repository layout

```
Authority/   directory authority library + CLI
Relays/      relay library (guard/middle/exit) + CLI
Client/      client library (SOCKS proxy, hidden services) + CLI
testnet/     start.sh / stop.sh for a local loopback network
vendor/      vendored crates, pinned by vendor.sha256
build.sh     verify vendor/, then cargo build --locked
ci-check.sh  vendor re-verification, locked builds, cargo audit, cargo deny
e2e-*.sh     end-to-end tests on loopback
```

`Relays/` and `Authority/` share one library lineage, while `Client/` is a separate implementation of the same wire protocol. A protocol change has to land in both, and the test suites pin the byte layout so the two cannot drift apart.
