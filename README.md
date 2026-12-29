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

**Full guide: [`DOCUMENTATION.md`](DOCUMENTATION.md)**: running an authority and relays, every client and service flag, config files, hidden services, systemd units, troubleshooting.

## Quick start

You need Linux, Rust 1.89 or newer, and `curl`.

```bash
./build.sh all --release       # verifies the vendor trees first, then builds all three crates
./testnet/start.sh             # authority + guard + 3 middles + 2 exits + SOCKS client, on loopback
curl --socks5-hostname 127.0.0.1:9050 http://example.com
./testnet/stop.sh
```

`testnet/start.sh` waits for every node to come up, then starts the client with its SOCKS5 proxy on `127.0.0.1:9050`. Always use hostname mode (`--socks5-hostname`, or "Proxy DNS when using SOCKS v5" in Firefox) so names are resolved at the exit, not on your machine.

### Try a hidden service

With the testnet running:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory ./www &     # any local web server

./Client/target/release/allium service \
  --hidden-service-port 127.0.0.1:8080 --hidden-service-dir /tmp/mysite \
  --authority 127.0.0.1:9000 --allow-unpinned-authority --min-guard-age 0 &

# wait for the service to print "published descriptor for ….allium", then:
curl --socks5-hostname 127.0.0.1:9050 http://$(cat /tmp/mysite/hostname)/
```

The testnet uses demo settings (an open authority, no identity pinning, `--min-guard-age 0`). They are fine for a local test and wrong for anything real; the guide explains the pinned setup.

## Components

| Component | Binary | Source |
|---|---|---|
| Directory authority | `allium-authority-cli authority` | `Authority/` |
| Relays | `allium-relay-cli guard\|middle\|exit` | `Relays/` |
| Client (SOCKS5 proxy) | `allium client` | `Client/` |
| Hidden service | `allium service` | `Client/` |
| Echo server (testing) | `allium echo` | `Client/` |

Binaries land in `Client/target/release/allium`, `Relays/target/release/allium-relay-cli` and `Authority/target/release/allium-authority-cli`.

## What it does

- **UDP end to end.** Fixed-size 1192-byte cells, cell-level reliability and congestion control.
- **Encrypted layer headers.** The next relay and the final destination travel inside each hop's encrypted layer, so a tap between two relays sees only sequence numbers, lengths and ciphertext.
- **Hybrid post-quantum handshake.** X25519 plus ML-KEM-768 on circuits built from the directory, for relays that publish an ML-KEM key. `--require-pq` makes a client or a hidden service refuse a classical-only hop, except the [directory authority's](#current-limits).
- **Pinned identities.** Clients pin the authority's Ed25519 key with `--trust-authority`, and the binaries refuse to run unpinned unless you pass `--allow-unpinned-authority`.
- **Guard rules.** The client keeps its guard across restarts and will not accept a brand-new relay as an unpinned guard until it has seen it for `--min-guard-age` (default six hours).
- **Optional stream isolation.** `--isolate-by-destination` gives each first-party site its own circuit. It is off by default.
- **Hidden services.** Blinded, encrypted descriptors, introduction and rendezvous points, vanguards, and optional client authorization (only listed clients can find the service). A service replaces introduction points it has lost, and a client tries another introduction or rendezvous point when one fails.
- **Exit policy.** A port allow-list, and a block on private, loopback and link-local destinations.
- **Flood limits on the directory authority.** Per-subnet rate and relay limits, a descriptor cap, and an allowlist mode (`--authorities`). A sustained publish flood can still lock hidden services out.
- **Hash-pinned, vendored dependencies** for every crate, checked before every build. Builds never touch the network.

## Current limits

- **Hidden services are slow** (about 30 to 40 KB/s).
- **A lossy network can still defeat a connection.** Lost data and setup requests are resent, but each step has a time limit, and sometimes a connection, or a hidden service's start, fails.
- **Keep clocks synchronised.** Keep every machine within 2 minutes of the authority. Further behind, or about 12 minutes ahead, a client or relay is refused the relay list, and a relay or hidden service further ahead than 2 minutes has its descriptor refused.
- **Not everything is post-quantum.** The hop to the directory authority is always classical, including for hidden-service descriptor lookups and publishes.
- **No proof of work** on hidden-service publishes or introductions.
- **Upgrade relays and the authority together with the client** to get the behaviour described here. A relay running older code publishes no ML-KEM key.

The full list is in [`SECURITY-STATUS.md`](SECURITY-STATUS.md#still-open).

## Testing

```bash
(cd Client && cargo test --release)       # likewise Relays/ and Authority/
./e2e-loopback.sh                         # authority, relays, hidden service, throughput, post-quantum
./e2e-guard-history.sh                    # guard-age policy
./e2e-hs-publish-load.sh                  # 24 hidden services publishing through one middle
./ci-check.sh                             # vendor check, locked builds, cargo audit, cargo deny
```

Each crate also has a dependency-free fuzz test of every wire decoder (`tests/fuzz_decoders.rs`).

## Memory safety

`Authority/` and `Relays/` use `#![forbid(unsafe_code)]`. `Client/` has three small `unsafe { libc::… }` calls left (`signal`, `setsockopt`, `poll`); everything else is safe Rust. Vendored crypto dependencies do use `unsafe`. Details are in the guide.

## Security

Memory safety is not the same as security, and Allium has had no outside cryptographic review. It protects against a single relay seeing both ends of a connection; it does **not** protect against an observer who can watch both ends, and a network of a few relays run by one person offers little anonymity. An open authority (`--allow-open-authority`) accepts any relay and is for demos only. [`SECURITY-STATUS.md`](SECURITY-STATUS.md) lists each finding from the internal review (`docs/audit/11.20-report.md` and its companions) with its status and when it was last checked, and what is still open.

## Repository layout

```
Authority/       directory authority library + CLI
Relays/          relay library (guard/middle/exit) + CLI
Client/          client library (SOCKS proxy, hidden services) + CLI
docs/audit/      archived reports from the 11.20 internal security review
testnet/         start.sh / stop.sh for a local loopback network
vendor/          vendored crates for the Client, pinned by vendor.sha256
vendor-server/   vendored crates for Relays and Authority, pinned by vendor-server.sha256
build.sh         verify the vendor trees, then cargo build --locked
ci-check.sh      vendor checks, locked builds, cargo audit, cargo deny
e2e-*.sh         end-to-end tests on loopback
```

`Relays/` and `Authority/` share one library lineage, while `Client/` is a separate implementation of the same wire protocol. A protocol change has to land in all three, and the test suites pin the byte layout so they cannot drift apart.
