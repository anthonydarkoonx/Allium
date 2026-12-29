# Allium documentation

This is the operator and user guide for Allium v12.10. For a short overview and a five-minute start, see [`README.md`](README.md).

The guide was checked against the v11.43 source and binaries, and updated for later changes where they apply. Where a behaviour is a limitation or an open gap, it says so. Defaults quoted below are meant to be the ones in this release.

**Contents**

1. [Concepts](#1-concepts)
2. [Building](#2-building)
3. [Local test network](#3-local-test-network)
4. [Directory authority](#4-directory-authority)
5. [Relays](#5-relays)
6. [Client](#6-client)
7. [Hidden services](#7-hidden-services)
8. [Config files](#8-config-files)
9. [Running in production](#9-running-in-production)
10. [Development and testing](#10-development-and-testing)
11. [Security model and limits](#11-security-model-and-limits)
12. [Troubleshooting](#12-troubleshooting)
13. [Reference](#13-reference)

---

## 1. Concepts

### Roles

| Role | Binary and command | Job |
|---|---|---|
| Directory authority | `allium-authority-cli authority` | Accepts relay descriptors, serves the signed relay list, and stores hidden-service descriptors |
| Guard | `allium-relay-cli guard` | First hop; the only relay a client talks to directly |
| Middle | `allium-relay-cli middle` | Second hop; reached by EXTEND through the guard |
| Exit | `allium-relay-cli exit` | Last hop; opens the real TCP (and optionally UDP) connections and enforces an exit policy |
| Client | `allium client` | Builds circuits and runs a local SOCKS5 proxy |
| Hidden service | `allium service` | Publishes a `.allium` address in front of a local server |
| Echo server | `allium echo` | A tiny test destination for the demo `--self-test` |

### The path

```
 Client ──UDP──▶ Guard ──UDP──▶ Middle ──UDP──▶ Exit ──TCP──▶ Internet
```

A circuit always has three hops. Every hop speaks **UDP**: the authority, the relays and the client all use UDP, so firewalls must allow UDP, not TCP, on the ports you choose. Traffic is split into fixed-size 1192-byte cells (an 8-byte header: circuit id, command, length and a reserved byte, then a 1184-byte payload buffer). Which relay is next, and the final destination, are carried inside each hop's encrypted layer, so a relay only learns its neighbours.

Per-hop keys come from a handshake that combines X25519 with ML-KEM-768 (a post-quantum KEM). The client's default cipher is ChaCha20-Poly1305. With `--require-pq` a client or a hidden service refuses any hop that cannot do the post-quantum half. The one exception is the directory authority: nobody learns its ML-KEM key, so the directory fetch, and the last hop of the circuit that looks up or publishes a hidden-service descriptor, are classical. Because the keys come from relay descriptors, a route given by hand (`--guard`, `--middle`) has none and is refused for hidden services. A service also needs ML-KEM keys on the relays it uses as vanguards.

### Identities and pinning

Every authority and relay has a 32-byte master key, stored hex-encoded in the file you give to `--identity-file`. The file is created on the first run. **Always set `--identity-file`**; without it the node is a brand-new identity on every start.

- An authority prints its identity when it starts:
  `allium authority: identity (for --trust-authority/--authorities): <64 hex chars>`
- Clients, services and relays **pin** the authority's identity with `--trust-authority HEX`. Without a pin, anyone who can answer at the authority's address could impersonate it, so the binaries refuse to run with `--authority` and no pin unless you pass `--allow-unpinned-authority`. That flag is for demos and local tests only.
- Relay identities are not pinned by hand in normal use. The client learns them from the authority's signed vote. You can pin them anyway with `--trust-guard`, `--trust-middle` and `--trust-exit`.

### What the authority does

Relays publish a signed descriptor to the authority at startup and then every `--publish-interval` seconds (default 1200). They also refresh their list of other relays from it. A client fetches the list, verifies the authority's signed vote, and picks a guard, middle and exit. Clients and relays use the list only with a signed vote: there is no unsigned fallback. Keep the clocks of all machines synchronised, within 2 minutes of the authority's. A vote is accepted from 2 minutes before it was signed until 12 minutes after. A descriptor, a relay's or a hidden service's, may start up to 2 minutes ahead of the clock that checks it, and expires with no allowance.

A relay's `--bind` host is **the address it publishes**. This CLI has no separate advertise option, so bind to the real address other nodes can reach.

### Guard rules

A client does not accept a brand-new relay as its guard. It only picks an unpinned guard that it has seen in the directory for at least `--min-guard-age` seconds (default 21600, six hours). It remembers its chosen guard in a state file (see [6.3](#63-guard-persistence-and-guard-age)). On a new test network no relay has any history, so local tests pass `--min-guard-age 0`.

---

## 2. Building

You need Rust 1.89 or newer on Linux. Nothing else is required to build.

```bash
./build.sh all --release       # or: client | relays | authority
```

`build.sh` first runs `verify-vendor.sh`, which checks every file under `vendor/` (the Client's dependencies) and `vendor-server/` (Relays and Authority) against `vendor.sha256` and `vendor-server.sha256` (the exact file set and contents of each). Only then does it run `cargo build --locked`, so `Cargo.lock` cannot change silently. The check has to run before cargo, not inside a build script, because dependency build scripts execute during compilation.

Binaries:

| Binary | Path |
|---|---|
| Client, hidden service, echo | `Client/target/release/allium` |
| Relays | `Relays/target/release/allium-relay-cli` |
| Authority | `Authority/target/release/allium-authority-cli` |

Notes:

- All three crates build only from vendored sources: `Client/.cargo/config.toml` replaces crates.io with `../vendor`, and `Relays/.cargo/config.toml` and `Authority/.cargo/config.toml` replace it with `../vendor-server` (one tree holding both crates' dependencies, including `tokio`). A build never touches the network, and fails if a locked crate is missing from the vendor tree. `vendor-server/` is about 130 MB because it holds every platform's crates, Windows ones included; they are kept so the tree is byte-for-byte what `cargo vendor` produces and can be checked against crates.io.
- Plain `cargo build` inside a crate works too, but skips the vendor check. Use `build.sh` for anything you will run for real.
- To update a vendored dependency, change the crate's `Cargo.lock` (`cargo update -p NAME` needs network, so run it in a copy of the crate without its `.cargo/` directory), then re-vendor and regenerate the manifest, and confirm with `./ci-check.sh`:

  ```bash
  # Client:             cargo vendor --locked --versioned-dirs --manifest-path Client/Cargo.toml vendor
  # Relays + Authority: cargo vendor --locked --versioned-dirs --manifest-path Relays/Cargo.toml -s Authority/Cargo.toml vendor-server
  (cd vendor && LC_ALL=C find . -type f | LC_ALL=C sort | xargs -d '\n' sha256sum) > vendor.sha256            # likewise vendor-server.sha256
  ```

  Run `cargo vendor` from outside the crate (or with its `.cargo/` directory moved away), since inside it cargo reads the old vendor tree instead of crates.io.

---

## 3. Local test network

```bash
./build.sh all --release
./testnet/start.sh      # authority + guard + 3 middles + 2 exits + SOCKS client
curl --socks5-hostname 127.0.0.1:9050 http://example.com
./testnet/stop.sh
```

`start.sh` launches, in order, the authority on `127.0.0.1:9000`, one guard, three middles and two exits (loopback addresses in different /16 blocks, ports 9010–9015), waits for each relay to publish, pauses six seconds so the relays learn about each other, and then starts the client with its SOCKS5 proxy on `127.0.0.1:9050`. If the client races the directory, it retries up to three times. It refuses to start if a testnet is already running.

`stop.sh` sends SIGTERM to everything it started, waits up to 15 seconds, and only then force-kills stragglers. A normal shutdown takes a few seconds.

Set `PUBLISH_INTERVAL=2 ./testnet/start.sh` to make the relays republish every 2 seconds instead of every 600; that is a quick way to stress the directory code.

Logs, identity keys and the pid list go in `testnet/logs/`, `testnet/keys/` and `testnet/pids`. All three are git-ignored.

The testnet uses demo settings: `--allow-open-authority`, `--allow-private-extend` (relays are allowed to address each other on loopback), `--allow-unpinned-authority` and `--min-guard-age 0`. Do not copy them into a real deployment.

The end-to-end scripts start their own networks and are the best worked examples of how the pieces fit:

| Script | What it checks |
|---|---|
| `e2e-loopback.sh` | An authority, relays, a hidden service and a SOCKS client; a rendezvous; 64 MB throughput; an unpublished address refused cleanly. `E2E_RELAY_WORKERS=4 ./e2e-loopback.sh` runs the guards and middles with 4 workers each |
| `e2e-guard-history.sh` | The guard-age policy end to end |
| `e2e-hs-publish-load.sh` | 24 hidden services publishing through the same middle relay |

---

## 4. Directory authority

### 4.1 Running one

```bash
./allium-authority-cli authority \
  --bind 0.0.0.0:9000 \
  --name authority \
  --identity-file keys/authority.key \
  --allow-open-authority
```

On every start the authority prints its identity. Copy it; clients and relays need it for `--trust-authority`.

The authority **refuses to start** unless you pass either `--authorities` (an allowlist of relay identities) or `--allow-open-authority`. It also prints a loud warning in open mode.

### 4.2 Flags

| Flag | Default | Meaning |
|---|---|---|
| `--bind IP:PORT` | required | UDP address to listen on |
| `--name NAME` | `authority` | Human-readable node name |
| `--identity-file PATH` | none | 32-byte master key, hex. Created if missing. Without it the key is not persisted |
| `--idle-timeout SECONDS` | library default | Reap idle circuits after this long |
| `--require-return-routability BOOL` | `true` | Require each CREATE's backward-authenticity token. Takes a value: `--require-return-routability=false` |
| `--allow-private-extend` | off | Allow EXTEND to private, loopback and link-local addresses. Loopback test networks only |
| `--authorities HEX[,HEX…]` | none | Allowlist of relay identity keys whose descriptors are accepted |
| `--allow-open-authority` | off | Accept descriptors from **any** relay with any self-made identity |

The authority has no `--config` option. Use flags, or a systemd unit.

### 4.3 Open versus allowlisted

`--allow-open-authority` means anyone who can reach the UDP port can register a relay. An attacker could fill the directory with relays they control and have clients pick them. Use it for a demo or a private network where every process is yours.

For anything exposed, use `--authorities`:

```bash
./allium-authority-cli authority --bind 0.0.0.0:9000 \
  --identity-file keys/authority.key \
  --authorities HEX_OF_GUARD,HEX_OF_MIDDLE,HEX_OF_EXIT
```

- The value is a comma-separated list of **relay identity hexes**: no addresses, no ports.
- A descriptor is checked against the list by the identity that signed it, not by where it came from. A relay can move to another IP and keep publishing, as long as it keeps the same `--identity-file`.
- A relay not on the list is rejected before it is ever listed.
- Do not confuse this with a relay's or client's `--authority` (singular): that is an *address* of an authority to talk to. `--authorities` (plural) is an *allowlist of relay identities* and exists only on the authority.

To onboard a new relay while locked down, get its identity hex, add it to `--authorities`, and restart the authority. Every restart needs the **complete** list, so keep it somewhere durable.

**Getting a relay's identity hex:** each relay prints its public identity when it starts:

```
allium-relay guard: identity (for an authority's --authorities): a677cd12e4f3342c0a35fdf4eab3197ba82de104c010f085d523b49c194dd802
```

Copy it into the authority's `--authorities` list. (The key file is not the identity: it holds the private master key.) Every relay must run with `--identity-file`, or its identity changes at each restart and its allowlist entry stops matching; a relay started without one prints a warning saying so. A relay the allowlist does not include logs `refused the descriptor: descriptor identity is not a trusted directory authority`.

### 4.4 What the authority defends against

The directory protects itself against being filled up or crowded out, with built-in limits that have no CLI flags in this release: a per-subnet publish rate limit and a per-subnet cap on live relays (IPv4 `/16`, IPv6 `/32`, by the address a relay published from), and an overall descriptor cap with refresh-aware eviction.

Known limits: this release has no bandwidth-weighted scoring from a measurement file, and the multi-authority signed-vote quorum is client-side only (see [6.5](#65-several-authorities)).

### 4.5 Firewall

Open **UDP** on the authority's port and on each relay's port. For example with `ufw`:

```bash
sudo ufw allow 9000/udp
```

---

## 5. Relays

### 5.1 Running one

```bash
R=./allium-relay-cli
AUTH=203.0.113.10:9000
KEY=<authority identity, 64 hex chars>

$R guard  --bind 203.0.113.10:9001 --identity-file keys/guard.key  --name guard \
          --authority $AUTH --trust-authority $KEY
$R middle --bind 203.0.113.10:9002 --identity-file keys/middle.key --name middle \
          --authority $AUTH --trust-authority $KEY
$R exit   --bind 203.0.113.10:9003 --identity-file keys/exit.key   --name exit \
          --authority $AUTH --trust-authority $KEY --allow-ports 80,443
```

- The host in `--bind` is the address published to the directory, so it must be a real, reachable address (not `0.0.0.0`).
- The relay prints its identity at startup and `published descriptor to …` when it has registered.
- With `--authority` set you must give `--trust-authority HEX`, or `--allow-unpinned-authority` for a demo.
- Relays have no `--config` option.

### 5.2 Flags (all relay roles)

| Flag | Default | Meaning |
|---|---|---|
| `--bind IP:PORT` | required | UDP address; its host is published |
| `--name NAME` | the role name | Node name |
| `--identity-file PATH` | none | Master key file (hex). Created if missing. **Set this** |
| `--idle-timeout SECONDS` | 300 | Reap idle circuits |
| `--max-circuit-age SECONDS` | unlimited | Hard cap on a circuit's lifetime, on top of the idle timeout |
| `--allow-private-extend` | off | Allow EXTEND to private/loopback/link-local addresses. Loopback test networks only |
| `--require-return-routability BOOL` | `true` | Backward-authenticity token check |
| `--authority IP:PORT[,IP:PORT…]` | none | Authorities to publish to and fetch from |
| `--trust-authority HEX` | none | Pin the authority's identity. Required whenever `--authority` is set |
| `--allow-unpinned-authority` | off | Proceed with `--authority` but no pin. Demo only |
| `--publish-interval SECONDS` | 1200 | How often to republish and refresh the directory. A publish cycle that fails is retried sooner: after 5 s, then 10 s, 20 s and so on up to 300 s (never longer than this interval) |

### 5.3 Exit flags

| Flag | Default | Meaning |
|---|---|---|
| `--allow-ports PORT[,PORT…]` | 80, 443, 8080, 8443 | TCP ports the exit will CONNECT to |
| `--allow-udp-ports PORT[,PORT…]` | none | UDP ports the exit will relay datagrams to |
| `--allow-private` | off | Allow CONNECT/RESOLVE to private and local addresses. **Dangerous**: it lets circuits reach the exit's own network |
| `--allow-amplification-ports` | off | Allow UDP to ports often abused for amplification (DNS, NTP, …) |

The exit blocks private, loopback and link-local destinations by default, including when a hostname resolves to one or an address is written in an unusual notation. Think carefully before running an exit: its operator's address is the one the destination sees.

### 5.4 Environment

| Variable | Meaning |
|---|---|
| `ALLIUM_RELAY_WORKERS` | Number of worker shards (independent event loops sharing the relay's address). Default 1, which is right for most relays: one worker moves about 30 MB/s on loopback. More workers use more cores, because the kernel spreads different clients across them. **Use more than 1 only on guards and middles.** Each worker gets a private socket for talking to its next hops, so circuits, EXTENDs and directory refreshes work. An **exit** relay with more than 1 worker cannot serve as a hidden-service introduction or rendezvous point (that state is per worker, and a service and its visitors reach different workers), so hidden services that pick it fail; the relay prints a warning. A single flow always lands on one worker, so extra workers help with many clients, not one fast download. Not measured: the throughput gain from extra workers |

### 5.5 What a relay sees

A guard sees the client's address and the middle's address. A middle sees only the guard and the exit. An exit sees the middle and the destination. No single relay sees both ends.

---

## 6. Client

### 6.1 Running a client

With an authority:

```bash
./allium client --authority 203.0.113.10:9000 --trust-authority <identity hex>
```

With a fixed route and no authority:

```bash
./allium client --guard 203.0.113.10:9001 --middle 203.0.113.10:9002 --exit 203.0.113.10:9003
```

A complete manual route (all three of `--guard`, `--middle`, `--exit`) wins outright: the authority is not contacted, except that `--fetch-onion` always needs one.

The client opens a SOCKS5 proxy on `127.0.0.1:9050`. Point any SOCKS5-capable program at it:

```bash
curl --socks5-hostname 127.0.0.1:9050 https://example.org
```

**Always use hostname mode** (`--socks5-hostname`, or "Proxy DNS when using SOCKS v5" in Firefox) so names are resolved at the exit, not on your machine.

The proxy accepts SOCKS5 with no authentication only. Username and password are not used, and different credentials do **not** give you separate circuits in this release. See [6.4](#64-stream-isolation) for how to separate traffic.

`Ctrl-C` or SIGTERM stops the client; shutdown takes a few seconds.

### 6.2 Client flags

The client parses its own arguments; it has no `-h`. The `--config PATH` (or `-f PATH`) option, if used, goes **before** the role: `allium --config client.toml client`.

| Flag | Default | Meaning |
|---|---|---|
| `--authority HOST:PORT[,…]` | none | Authority or authorities to fetch the route from |
| `--trust-authority HEX[,HEX…]` | none | Pin the authority identity. Required with `--authority`, unless the next flag |
| `--allow-unpinned-authority` | off | Skip the pin. Demo only |
| `--authority-quorum N` | strict majority | Minimum number of authorities that must agree |
| `--guard`, `--middle`, `--exit` | none | Fixed route hops, `HOST:PORT` |
| `--trust-guard`, `--trust-middle`, `--trust-exit` | none | Pin hop identities (comma-separated 32-byte hex keys) |
| `--socks-port N` | 9050 | Local SOCKS5 port |
| `--isolate-by-destination` | off | One circuit per first-party site (see 6.4) |
| `--require-pq` | off | Refuse a hop that is classical-only (the authority's excepted) |
| `--allow-udp` | off | Enable SOCKS5 UDP ASSOCIATE (the exit also needs `--allow-udp-ports`) |
| `--min-guard-age SECONDS` | 21600 | Minimum directory history for an unpinned guard. `0` turns the check off |
| `--state-file PATH` | `~/.allium/state` | Where the chosen guard and guard history are kept. `""` disables persistence |
| `--timeout SECONDS` | 5 | Per-hop handshake reply timeout, per attempt |
| `--retries N` | 2 | Extra attempts per hop. An unanswered handshake is resent after 0.75 s and then at least every 2 s, until the time of all attempts has passed |
| `--connect-attempts N` | 3 | How many times to try a stream CONNECT (at least 1) |
| `--connect-timeout SECONDS` | 15 | Per-attempt CONNECT timeout (must be positive) |
| `--keepalive-interval SECONDS` | 90 | Keepalive so the circuit is not pruned while idle. `0` disables |
| `--mtu N` | 256 | Payload fragment size for data sent into the circuit |
| `--no-congestion` | off | Disable congestion control |
| `--fetch-onion ADDR.allium` | none | Fetch one hidden-service page, print the response and exit. Exits with status 1 if the whole response does not arrive |
| `--fetch-onion-path PATH` | `/` | Path to request with `--fetch-onion` |
| `--client-auth-key-file PATH` | none | This client's private authorization key (for restricted hidden services) |
| `--print-client-auth-key` | off | Print this client's public authorization key and exit |
| `--self-test`, `--target HOST:PORT` | off, `127.0.0.1:9100` | Demo: send one CONNECT through the circuit to a target (use with `allium echo`) and exit |

If `--authority` is unset and there is no complete manual route, the client falls back to a built-in default authority (empty in this source tree) or to the `ALLIUM_DEFAULT_AUTHORITY` and `ALLIUM_DEFAULT_TRUST_AUTHORITY` environment variables. If none of these exist, it exits with `either all of --guard/--middle/--exit, or --authority, is required`.

### 6.3 Guard persistence and guard age

The client stores its entry guard in `--state-file` (default `~/.allium/state`) and writes a history of when it first saw each guard next to it, with `0600` permissions. Reusing the same guard across runs makes it much harder for an adversary running relays to be placed in your path repeatedly. A client without persistence would pick a fresh random guard every start.

An unpinned guard must have been seen for `--min-guard-age` seconds. A new network (or a state file you just deleted) has no history, so the client reports:

```
could not pick a route from the directory: 1 self-declared guard(s) are live, but none has been
observed for the required 21600s yet ...
```

Run against a network you operate with `--min-guard-age 0`, or wait. Pinning a guard with `--trust-guard` removes the age requirement for that guard.

### 6.4 Stream isolation

By default, all your traffic shares one circuit (replaced by a new one if a CONNECT fails). Pass `--isolate-by-destination` and the client builds one circuit per **first-party site**: subdomains of the same registrable domain share a circuit, different sites get different ones. This costs extra circuit builds, so it is slower and uses more relays' resources.

SOCKS credentials do not select a circuit in this release. To keep two applications apart, run two clients on different `--socks-port`s, each with its own `--state-file` if you want separate guards.

### 6.5 Several authorities

`--authority` takes a comma-separated list. The client fetches signed votes from each, requires at least `--authority-quorum` of them (default a strict majority: `n/2 + 1`), and errors if the quorum is larger than the number of authorities given. The consensus rules prefer a median over a mean for measured values, to resist a single lying authority.

### 6.6 UDP

`--allow-udp` turns on SOCKS5 `UDP ASSOCIATE`. The exit must also list the destination port with `--allow-udp-ports`, and by default it still refuses ports commonly used for amplification attacks.

---

## 7. Hidden services

A hidden service lets you publish a local server under a `.allium` address without revealing where it runs. Clients reach it through a rendezvous point, and neither side learns the other's address.

### 7.1 Running one

You need a local web server (or any server speaking plain HTTP) and an authority.

```bash
# any local server on 127.0.0.1:8080, for example:
python3 -m http.server 8080 --bind 127.0.0.1 --directory ./www &

./allium service \
  --hidden-service-port 127.0.0.1:8080 \
  --hidden-service-dir ~/.allium/hidden_service/mysite \
  --authority 203.0.113.10:9000 --trust-authority <authority identity hex>
```

On first run the service creates its key, derives its address, and publishes a descriptor. It prints something like:

```
service: published descriptor for iww7den7….allium (period 20775, 2 intro point(s)); next publish in 1200s
```

The address is also written to `<hidden-service-dir>/hostname`. Visit it through any client:

```bash
curl --socks5-hostname 127.0.0.1:9050 http://$(cat ~/.allium/hidden_service/mysite/hostname)/
```

Any hostname ending in `.allium` is routed to the hidden service automatically. The traffic between client and service is end-to-end encrypted and authenticated, and opaque to the rendezvous point.

### 7.2 Service flags

| Flag | Default | Meaning |
|---|---|---|
| `--hidden-service-port IP:PORT` | required | Local address of the server to forward to |
| `--hidden-service-dir DIR` | `~/.allium/hidden_service/<name>` | Directory holding the key and `hostname`. Created with owner-only permissions |
| `--identity-file PATH` | `<dir>/hs_ed25519_secret_key` | The service's long-term key. **Back it up**: it is the address |
| `--name NAME` | `service` | Used for the default directory and log labels |
| `--authority`, `--trust-authority`, `--allow-unpinned-authority`, `--authority-quorum` | | As for the client. `--authority` is required |
| `--guard`, `--middle` | none | Optional fixed first hops |
| `--trust-guard`, `--trust-middle` | none | Pin hop identities |
| `--min-guard-age SECONDS` | 21600 | As for the client |
| `--intro-count N` | 3 | Number of introduction points |
| `--require-pq` | off | Refuse a hop that is classical-only (the authority's excepted) |
| `--publish-interval SECONDS` | 1200 | How often to republish the descriptor. A publish that fails or is refused is retried sooner: after 5 s, then 10 s, 20 s, 40 s and every 60 s (never longer than this interval) |
| `--timeout`, `--retries`, `--keepalive-interval` | 5, 2, 90 | As for the client |
| `--allow-short-rendezvous` | off | Allow a rendezvous circuit with no extra hop when none is available. Off because a hostile rendezvous point could then learn the service's fixed middle relay |
| `--client-auth-key HEX` | none | Authorize a client by its public key. Repeatable |

The service directory also holds state files: `guard.state` and its history, `vanguards.state`, and the introduction key. Keep the directory private.

### 7.3 Vanguards

A service's long-lived circuits end at relays it does not control: an introduction point (picked at random) and a rendezvous point (named by the client). An adversary running relays would learn the hop before those, then the one before that, and so walk back to the service's guard. Allium keeps layered, persistent "vanguard" relays for the middle positions of a service's circuits to make that walk much harder. If not enough distinct relays exist to satisfy the rules, a service logs `no valid pair of vanguard relays`; a small test network needs enough middles in separate /16 blocks.

A service checks each introduction point every `--keepalive-interval` seconds (default 90) by sending its registration again. After three unanswered checks it sets up another, on a relay it is not already using where there is one, and publishes a new descriptor at once. Failed or short-lived introduction points are replaced with a delay that doubles from 30 s to 10 minutes. A keepalive interval of 0 turns the checks off.

### 7.4 Restricting who can find the service

By default anyone who knows the address can connect. With client authorization, only clients whose public keys you list can even learn the introduction points:

```bash
# On each client machine: create a key and print the public half.
./allium client --client-auth-key-file ~/.allium/client.key --print-client-auth-key
#   client: your client-authorization public key is 081afc…   (safe to share; keep the key file private)

# On the service:
./allium service … --client-auth-key 081afc…            # repeat for each client
# Then, on the client, connect using that key file:
./allium client --authority … --trust-authority … --client-auth-key-file ~/.allium/client.key
```

When you add keys, the service logs `encrypted for N authorized client(s)`. A client without the right key cannot reach the service: its client stops with an error.

To fetch one page without running a proxy:

```bash
./allium client --authority … --trust-authority … --client-auth-key-file … --fetch-onion ADDR.allium --fetch-onion-path /
```

This prints the HTTP response (headers and body) and exits. It waits as long as data keeps arriving, and gives up after four times `--timeout` (at least 15 seconds) with nothing new. A response that did not arrive whole is not printed: the command says how far it got and exits with status 1. It holds at most 64 MiB; use the SOCKS proxy for anything larger.

---

## 8. Config files

The **client** and **service** accept `--config PATH` / `-f PATH` before the role. The relay and authority binaries do not; configure them with flags or a systemd unit.

Precedence is: command-line flag, then config file, then built-in default.

Two formats are accepted, chosen by file extension:

- A file ending in `.toml` is parsed as TOML with `[client]`, `[client.trust]`, `[service]` and `[service.trust]` tables.
- Any other file is read as a flat Tor-style `alliumrc`: one `Keyword value` per line, `#` comments, no sections. Keywords are case-insensitive. A keyword that does not apply to the role being run is rejected.

### 8.1 TOML example: a client

```toml
# client.toml
[client]
authority = "203.0.113.10:9000"
socks_port = 9050
isolate_by_destination = true

[client.trust]
authority = "<authority identity hex>"
```

```bash
./allium --config client.toml client
```

TOML keys are the snake_case forms of the flags (`socks_port`, `isolate_by_destination`, `keepalive_interval`, …). In `[client.trust]` the keys are `authority`, `allow_unpinned`, `guard`, `middle` and `exit`. A service uses `[service]` and `[service.trust]` the same way, with keys such as `hidden_service_dir`, `hidden_service_port`, `intro_count` and `client_auth_keys` (a list).

### 8.2 alliumrc example: a hidden service

```
# service.alliumrc
Authority 203.0.113.10:9000
TrustAuthority <authority identity hex>
HiddenServiceDir /home/me/.allium/hidden_service/mysite
HiddenServicePort 80 127.0.0.1:8080
```

```bash
./allium --config service.alliumrc service
```

### 8.3 alliumrc example: a client

```
# client.alliumrc
Authority 203.0.113.10:9000
TrustAuthority <authority identity hex>
SocksPort 9050
IsolateByDestination 1
RequirePostQuantum 1
```

### 8.4 alliumrc keywords

| Keyword | Roles | Equivalent flag |
|---|---|---|
| `Authority` | client, service | `--authority` |
| `TrustAuthority` | client, service | `--trust-authority` |
| `AuthorityQuorum` | client, service | `--authority-quorum` |
| `Guard`, `Middle` | client, service | `--guard`, `--middle` |
| `Exit` | client | `--exit` |
| `TrustGuard`, `TrustMiddle` | client, service | `--trust-guard`, `--trust-middle` |
| `TrustExit` | client | `--trust-exit` |
| `SocksPort` | client | `--socks-port` |
| `Target`, `SelfTest` | client | `--target`, `--self-test` |
| `Mtu` | client | `--mtu` |
| `UseCongestionControl` | client | the opposite of `--no-congestion` |
| `AllowUdp` | client | `--allow-udp` |
| `IsolateByDestination` | client | `--isolate-by-destination` |
| `RequirePostQuantum` | client, service | `--require-pq` |
| `ConnectAttempts`, `ConnectTimeout` | client | `--connect-attempts`, `--connect-timeout` |
| `FetchOnion`, `FetchOnionPath` | client | `--fetch-onion`, `--fetch-onion-path` |
| `StateFile` | client | `--state-file` |
| `ClientAuthKeyFile` | client | `--client-auth-key-file` |
| `Timeout`, `Retries` | client, service | `--timeout`, `--retries` |
| `KeepalivePeriod` | client, service | `--keepalive-interval` |
| `HiddenServiceDir`, `HiddenServicePort` | service | `--hidden-service-dir`, `--hidden-service-port` |
| `HiddenServiceNumIntroductionPoints` | service | `--intro-count` |
| `RendPostPeriod` | service | `--publish-interval` |
| `ClientAuthorizedKey` | service | `--client-auth-key` (repeatable) |
| `Nickname`, `IdentityFile` | service | `--name`, `--identity-file` |

`--min-guard-age` and `--allow-short-rendezvous` are command-line only in this release.

---

## 9. Running in production

### 9.1 Layout

A typical single-VPS setup keeps binaries in `/opt/`, keys in a root-only directory, and one systemd unit per node:

```
/opt/Authority/target/release/allium-authority-cli
/opt/Relays/target/release/allium-relay-cli
/root/allium/keys/{authority,guard,middle,exit}.key      # chmod 700 the directory
```

The units below leave out `User=` and so run as root, for simplicity. Nothing here needs root (the ports are above 1024), so run them as a dedicated unprivileged user where you can, and put the keys in that user's directory.

### 9.2 systemd units

Authority (`/etc/systemd/system/allium-authority.service`):

```ini
[Unit]
Description=Allium directory authority
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/Authority
ExecStart=/opt/Authority/target/release/allium-authority-cli authority \
  --bind 0.0.0.0:9000 --name authority \
  --identity-file /root/allium/keys/authority.key \
  --authorities GUARD_HEX,MIDDLE_HEX,EXIT_HEX
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

The authority needs `--authorities …` or `--allow-open-authority`; without one of them it will not start.

An exit relay (`allium-exit.service`; guard and middle are the same with a different subcommand, port and key):

```ini
[Unit]
Description=Allium exit relay
After=network.target allium-authority.service

[Service]
Type=simple
WorkingDirectory=/opt/Relays
ExecStart=/opt/Relays/target/release/allium-relay-cli exit \
  --bind 203.0.113.10:9003 --name exit \
  --identity-file /root/allium/keys/exit.key \
  --authority 203.0.113.10:9000 \
  --trust-authority AUTHORITY_IDENTITY_HEX \
  --allow-ports 80,443
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

If you want to set `ALLIUM_RELAY_WORKERS`, put it in a drop-in at `allium-guard.service.d/override.conf` (or the middle's) under `[Service]`. Leave it at `1` on an exit (see [5.4](#54-environment)).

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now allium-authority allium-guard allium-middle allium-exit
sudo systemctl status allium-authority
journalctl -u allium-authority | grep 'identity (for'     # the pin to give clients
```

### 9.3 Updating

```bash
# copy the new release to the server, unpack it, then:
cd Authority && cargo build --release && cd ../Relays && cargo build --release && cd ..
sudo systemctl restart allium-authority
sudo systemctl restart allium-guard allium-middle allium-exit
```

The release includes `vendor/` and `vendor-server/`, so the build on the server needs no network access; run `./verify-vendor.sh` first if you want the hash check. Restart the authority before the relays, and keep every `--identity-file` as it is so identities (and pins) do not change.

### 9.4 Keys and backups

- The authority's key is what clients pin. Losing it means every client must be re-pinned to a new identity.
- A hidden service's `hs_ed25519_secret_key` *is* its address. Back it up; if it leaks, someone else can publish as you.
- Relay keys matter for the `--authorities` allowlist: keep each relay's `--identity-file` stable.
- Never commit key files. The repo's `.gitignore` excludes `*.key` and the testnet key directory.

---

## 10. Development and testing

### 10.1 Tests

```bash
(cd Client && cargo test --release)
(cd Relays && cargo test --release)
(cd Authority && cargo test --release)
```

At v12.10 these run 708, 881 and 888 tests respectively, all passing in CI. CI does not run the three end-to-end scripts listed in [section 3](#3-local-test-network).

### 10.2 Fuzz test

Each crate has `tests/fuzz_decoders.rs`, a dependency-free fuzz test of the wire decoders that parse untrusted bytes: cells, fragments, layer headers, the directory protocol, hidden-service messages, SOCKS messages and the handshake bodies. It feeds random, mutated, truncated and extended inputs, with the protocol magics prepended so parsing gets past the header, and requires that nothing panics. It is deterministic (fixed seed).

```bash
ALLIUM_FUZZ_ITERS=1000000 cargo test --test fuzz_decoders          # debug: overflow checks on
ALLIUM_FUZZ_ITERS=3000000 cargo test --release --test fuzz_decoders
```

The default is 20,000 iterations. A failure prints the offending input in hex. It is not coverage-guided, so a tool like `cargo fuzz` would reach deeper; that needs crates outside `vendor/`.

### 10.3 Memory safety

- `Authority/` and `Relays/` carry `#![forbid(unsafe_code)]` in both the library and the CLI, so any `unsafe` there fails to compile.
- `Client/` has three remaining `unsafe { libc::… }` calls in its CLI binary, none with pointer tricks: `signal` in `signals.rs`, `setsockopt` in `helpers.rs` and `poll` in `transport.rs`. Replacing them needs a safe-syscall crate such as `rustix`, which would have to be added to `vendor/`.
- `CircuitBuilder` holds its socket as a `SockHandle`, either borrowed or shared through an `Arc<UdpSocket>`, which is how `OwnedCircuit` owns a socket without any unsafe code.
- Vendored dependencies (especially the crypto crates) contain `unsafe`. They were not audited here.
- Miri checked the pure-logic cell, fragment and layer tests in the Authority library without finding undefined behaviour. Miri cannot run UDP sockets, so it did not cover networked code.

### 10.4 Supply chain

`./ci-check.sh` runs, in order:

1. `vendor/` and `vendor-server/` match `vendor.sha256` and `vendor-server.sha256`.
2. Both trees are exactly what crates.io serves for the lockfiles: `vendor/` for `Client/Cargo.lock`, `vendor-server/` for `Relays/Cargo.lock` and `Authority/Cargo.lock` (re-vendored in a temp directory and diffed; needs network).
3. `cargo build --locked` for all three crates.
4. `cargo audit --deny warnings` against all three lockfiles.
5. `cargo deny check advisories sources`.

Set `REQUIRE_AUDIT=1` to make a missing `cargo-audit` or `cargo-deny` an error, and `RUN_E2E=1` to add the end-to-end scripts. `.github/workflows/ci.yml` runs on every push and pull request, as three jobs:

- **checks**: `./ci-check.sh` with `REQUIRE_AUDIT=1` (the five steps above).
- **tests**: for each of Client, Relays and Authority, `cargo test --locked` (a debug build, so integer overflow checks are on), then the fuzz test with `ALLIUM_FUZZ_ITERS=1000000`. Each job first verifies both vendor trees, and the crates then build offline from them.
- **miri**: for each crate, Miri on the cell, fragment and layer tests with `-Zmiri-disable-isolation`. Miri cannot run UDP sockets, so networked code is not covered.

The end-to-end scripts are not in CI, because they depend on timing and need about a minute each; run them locally (or `RUN_E2E=1 ./ci-check.sh`) before a release.

### 10.5 Code layout

`Authority/allium/` and `Relays/allium/` are one library lineage; `Client/` is a separate implementation of the same wire protocol. A protocol change has to land in all three, and the test suites pin the byte layout so they cannot drift apart.

| Module | Job |
|---|---|
| `cell`, `fragment`, `layer`, `sizes` | Cell format, fragmentation and encrypted layer headers |
| `crypto`, `mlkem`, `handshake`, `onion`, `circuit` | Handshake, per-hop keys, circuit building |
| `reliability`, `congestion` | Cell-level reliability and congestion control |
| `directory`, `dirwire`, `consensus` | Descriptors, directory wire format, signed votes and quorum |
| `hiddenservice`, `hswire` | Hidden-service descriptors and introduction/rendezvous messages |
| `socks`, `socksproxy`, `stream` | SOCKS5 proxy and stream multiplexing |
| `exit`, `policy`, `relay` | Exit connections, exit policy, relay logic |
| `config`, `alliumrc` | TOML and flat config-file parsing |

---

## 11. Security model and limits

**Status: experimental.** Allium is an independent design, not a Tor implementation, and has had no outside cryptographic review. Do not rely on it where your safety depends on anonymity.

What the design aims to give you:

- A relay sees only its neighbours; no single relay sees both the client and the destination.
- A tap between two relays sees only sequence numbers, lengths and ciphertext.
- Pinned authority and (optionally) relay identities, so a network attacker cannot substitute the directory.
- Entry-guard persistence and a minimum history for guards, so a fresh malicious relay cannot immediately become your guard.
- A post-quantum hybrid handshake (`--require-pq` to enforce it).
- A directory that resists being flooded, an allowlist mode for the authority, and an exit that refuses private and loopback destinations.

What it does not give you:

- **No protection from a global observer.** Anyone who can watch both ends of a connection can correlate timing and volume. This is true of every low-latency onion network.
- **Anonymity depends on network size.** A handful of relays run by one person offers almost none.
- **An open authority is not secure.** `--allow-open-authority` lets any relay register.
- **Operational leaks are yours to avoid.** Applications can reveal who you are on their own (cookies, logins, DNS if you do not use hostname mode, browser fingerprints).
- **Known open issues.** [`SECURITY-STATUS.md`](SECURITY-STATUS.md) lists all 17 findings from the internal review with their status in this release, and the items still open, among them no proof of work on hidden-service publishes, and exit relays that cannot use more than one worker. The original reports are `docs/audit/11.20-report.md`, `docs/audit/11.20-recom.md`, `docs/audit/11.21-migration-report.md` and `docs/audit/11.38-hs-quota-report.md`.
- **Cryptography is unaudited.** The primitives come from the RustCrypto family and the post-quantum KEM from the in-tree `mlkem` module, but how they are combined has had no external review.

Report security problems privately to the repository owner.

---

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `the authority refuses to start` / exits immediately | You passed neither `--authorities` nor `--allow-open-authority`. Pass one |
| `--authority … is set without --trust-authority` | Pin it with the identity the authority printed, or add `--allow-unpinned-authority` for a demo |
| `1 self-declared guard(s) are live, but none has been observed for the required 21600s yet` | No guard has enough history. On your own test network use `--min-guard-age 0`; otherwise wait, or pin a guard with `--trust-guard` |
| `extend to hop "exit" … timed out on all 3 attempt(s)` right after startup | Relays have not yet learned about each other. Wait a few seconds and try again (`testnet/start.sh` does this for you) |
| `no valid pair of vanguard relays` (hidden service) | Too few middles, or several in one /16. Add more relays in different address blocks |
| A relay is never listed | It never published: check the relay's log for `published descriptor to …`; check the UDP port is open; check its `--bind` is a reachable address, not `0.0.0.0`; check it is on the authority's `--authorities` list if one is set. A relay retries a failed publish after 5 s, then 10 s, 20 s … up to 300 s, so a transient failure heals by itself |
| `refused the descriptor: this address block has already published 32 new identities in the last 3600s` | The authority limits each address block (IPv4 /16) to 32 new relay identities per hour. Testing more than 32 relays from one machine hits it, because they all publish from the same address. Use fewer relays, or wait an hour; real relays on separate networks are not affected |
| Hidden services fail when a relay has several workers | An **exit** relay is running with `ALLIUM_RELAY_WORKERS` above 1; its introduction and rendezvous state is per worker. Set it back to 1 on exits. Guards and middles are fine with more |
| `no directory consensus: only 0 valid authority vote(s), need 1 for a quorum` | No signed vote arrived or none was accepted; a client prints the reason on the line above. Check that the authority is running and reachable, that `--trust-authority` matches its identity, and that this machine's clock is right: a clock more than 2 minutes behind the authority's, or about 12 minutes ahead, has every vote refused |
| `descriptor for … is outside its validity window`, or `0 verified and live` | A clock is wrong: this machine's or the relay's. A descriptor may start at most 2 minutes ahead of the clock that checks it. Synchronise the clocks |
| `authority REFUSED the descriptor: descriptor is outside its validity window` (hidden service) | The service's clock is more than 2 minutes ahead of the authority's, or far behind it. Synchronise the clocks; the service tries again by itself |
| Client port already in use | Another client is on `--socks-port`; pick a different one |
| `either all of --guard/--middle/--exit, or --authority, is required` | Give a full manual route or an authority |
| A hidden service cannot be reached | The service is down or republishing; or the service is client-authorized and you have no (or the wrong) `--client-auth-key-file` |
| `--fetch-onion` says `the response is incomplete` | The rest of the response did not arrive. Try again; a larger `--timeout` waits longer. If it keeps happening, check the service's local web server and its log |
| DNS leaks | Your application resolved a name locally. Use `--socks5-hostname` / proxy-DNS mode |

Check each node's log first: it explains most start-up problems in plain text.

---

## 13. Reference

### Ports used in the default testnet

| Port | What |
|---|---|
| 9000/udp | authority (`127.0.0.1`) |
| 9010–9015/udp | guard, three middles, two exits (`127.10.0.1` … `127.70.0.1`) |
| 9050/tcp | client SOCKS5 proxy (`127.0.0.1`) |

### Defaults at a glance

| Setting | Default |
|---|---|
| Circuit length | 3 hops |
| Cell size | 1192 bytes |
| Cipher | ChaCha20-Poly1305 |
| Relay idle timeout | 300 s |
| Relay publish interval | 1200 s |
| Exit TCP ports | 80, 443, 8080, 8443 |
| Exit UDP ports | none |
| Client SOCKS port | 9050 |
| Client state file | `~/.allium/state` |
| Minimum guard age | 21600 s |
| Per-hop timeout, retries | 5 s, 2 |
| Keepalive | 90 s |
| Service introduction points | 3 |
| Service directory | `~/.allium/hidden_service/<name>` |

### Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `ALLIUM_RELAY_WORKERS` | relays | Worker shards; default 1; use more only on guards and middles |
| `ALLIUM_DEFAULT_AUTHORITY`, `ALLIUM_DEFAULT_TRUST_AUTHORITY` | client, service | Fallback authority address and its pin when none is given |
| `ALLIUM_FUZZ_ITERS` | tests | Iterations for the fuzz test |
| `REQUIRE_AUDIT`, `RUN_E2E` | `ci-check.sh` | See 10.4 |
