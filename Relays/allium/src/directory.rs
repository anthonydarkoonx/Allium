//! A signed relay directory: discovery without a central server.
//!
//! Port of Python's `directory.py`. See that module's docstring for the full
//! design rationale (self-signed [`RelayDescriptor`]s, an optional
//! trusted-authority allowlist, revocation/rotation via the validity window).
//!
//! ## Ed25519 (written but unverified pending real cargo build)
//!
//! [`RelayDescriptor::create`]/[`RelayDescriptor::verify`] need Ed25519
//! sign/verify. Per the dependency policy, this reuses
//! [`crate::nat::Ed25519Ops`] -- the same injected-closures type `nat.rs`
//! already defined for exactly this purpose -- rather than duplicating a
//! second copy of the same three `ed25519-dalek`-backed functions. This is a
//! deliberate signature deviation from Python (whose `create`/`verify` take
//! no such parameter, since `cryptography` is just imported and called
//! directly): both methods here take `&Ed25519Ops` explicitly, and
//! [`Directory`] stores one (`Ed25519Ops::real()` for production,
//! injectable for tests) so `Directory::publish` doesn't need it threaded
//! through every call site either. See `nat.rs`'s module docs for why the
//! three underlying functions are unbuildable/untestable in this sandbox
//! but everything built on top of them (here: `signing_payload`,
//! `check_structure`, `is_valid_at`, all of `Directory`'s selection/rate-limit
//! logic) is fully tested against a fake, deterministic signer.
//!
//! `_subnet_key`'s IPv4/IPv6 `/16`/`/32` classification is hand-rolled here
//! (`subnet_key`) rather than using a crate: `std::net::{Ipv4Addr,Ipv6Addr}`
//! parsing plus a manual prefix mask covers exactly what Python's
//! `ipaddress` module does for this one use.
//!
//! `_route_rng`'s production path (`seed=None`) draws straight from
//! `/dev/urandom`, matching Python's `secrets.SystemRandom` (every draw a
//! fresh OS CSPRNG output, nothing to recover state from). The seeded path
//! (`seed=Some(_)`, test-only in both languages) is **not** a bit-for-bit
//! port of Python's seeded `random.Random` (Mersenne Twister) -- reproducing
//! that PRNG exactly would be a large, load-bearing-nowhere undertaking; the
//! Rust port instead uses its own small, reproducible splitmix64-based PRNG
//! for the same purpose (deterministic route selection in a test), a
//! documented deviation.

use crate::cell::Command;
use crate::circuit::{Addr, CircuitBuilder, DEFAULT_SEND_JITTER};
use crate::consensus::{Trusted, Vote, compute_consensus, decode_vote, default_quorum, encode_vote_request, missing_identities};
use crate::dirwire::{
    DirReassembler, collect_reply, decode_fetch_reply, decode_fetch_request, decode_publish_request, encode_fetch_reply,
    encode_fetch_request_default, encode_publish_reply, fragment_message_default,
};
use crate::layer::Kind;
use crate::nat::{Ed25519Ops, NatError, Reachability, decode_reachability};
use crate::onion::{DEFAULT_CIPHER, seal_into_cell};
use crate::relay::{CircuitKeyTuple, RelayNode};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, UdpSocket};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Descriptor schema v2 constants
// ---------------------------------------------------------------------------

pub const DESCRIPTOR_VERSION_1: u32 = 1;
pub const DESCRIPTOR_VERSION_2: u32 = 2;
pub const CURRENT_DESCRIPTOR_VERSION: u32 = DESCRIPTOR_VERSION_2;

/// Self-reported sustainable throughput, bytes/second (u64, big-endian).
pub const EXT_BANDWIDTH: u8 = 1;
/// Exit port summary: u16 count, then that many (u16 lo, u16 hi) ranges.
pub const EXT_EXIT_PORTS: u8 = 2;
/// Family: concatenated 32-byte Ed25519 identities, sorted.
pub const EXT_FAMILY: u8 = 3;
/// NAT reachability (see [`crate::nat`]).
pub const EXT_REACHABILITY: u8 = 4;
/// The relay's current ML-KEM-768 encapsulation key (1184 bytes).
pub const EXT_PQ_KEM: u8 = 5;
const PQ_KEM_LEN: usize = 1184;

const MAX_EXTENSIONS: usize = 16;
const MAX_EXTENSION_LEN: usize = 2048;
const MAX_FAMILY: usize = 32;

/// Selection weight for a relay with no bandwidth information at all.
pub const UNMEASURED_BANDWIDTH_WEIGHT: u64 = 20_000;
/// Ceiling on a self-reported bandwidth's selection weight, bytes/second.
pub const MAX_SELF_REPORTED_BANDWIDTH: u64 = 12_500_000;

/// How long a freshly minted descriptor stays valid, in seconds.
pub const DEFAULT_DESCRIPTOR_LIFETIME: f64 = 3600.0;
/// Longest `not_after - not_before` span a [`Directory`] accepts by default.
pub const MAX_DESCRIPTOR_LIFETIME: f64 = DEFAULT_DESCRIPTOR_LIFETIME * 24.0;
/// How far ahead of this machine's clock a descriptor may start and still be
/// valid, as for signed votes. Clocks differ, and a descriptor starts at the
/// moment its publisher signed it. It still expires exactly at `not_after`.
pub const MAX_DESCRIPTOR_CLOCK_SKEW: f64 = 120.0;

pub const ROLE_GUARD: &str = "guard";
pub const ROLE_MIDDLE: &str = "middle";
pub const ROLE_EXIT: &str = "exit";

const DEFAULT_SUBNET_PREFIX_V4: u8 = 16;
const DEFAULT_SUBNET_PREFIX_V6: u8 = 32;

const KEY_LEN: usize = 32;
const SIG_LEN: usize = 64;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Base class for every directory failure (one-enum-plus-aliases, same
/// pattern as `HandshakeError`/`OnionError`/`CircuitBuildError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryError {
    Generic(String),
    SignatureInvalid(String),
    DescriptorExpired(String),
    DescriptorMalformed(String),
    DescriptorLifetimeTooLong(String),
    PreferredGuardUnavailable(String),
    SybilRateLimited(String),
}
impl From<crate::dirwire::DirWireError> for DirectoryError {
    fn from(e: crate::dirwire::DirWireError) -> Self {
        DirectoryError::Generic(format!("malformed directory reply fragment: {e}"))
    }
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DirectoryError::Generic(s)
            | DirectoryError::SignatureInvalid(s)
            | DirectoryError::DescriptorExpired(s)
            | DirectoryError::DescriptorMalformed(s)
            | DirectoryError::DescriptorLifetimeTooLong(s)
            | DirectoryError::PreferredGuardUnavailable(s)
            | DirectoryError::SybilRateLimited(s) => write!(f, "{s}"),
        }
    }
}
impl std::error::Error for DirectoryError {}

/// A descriptor's signature did not verify against its advertised identity.
pub type SignatureInvalid = DirectoryError;
/// A descriptor was outside its validity window when used.
pub type DescriptorExpired = DirectoryError;
/// A descriptor's version or signed extension block is structurally invalid.
pub type DescriptorMalformed = DirectoryError;
/// A descriptor's validity span exceeds this directory's accepted maximum.
pub type DescriptorLifetimeTooLong = DirectoryError;
/// `select_route` was asked to keep a specific guard that is not live.
pub type PreferredGuardUnavailable = DirectoryError;
/// A brand-new identity was refused for exceeding its subnet's rate limit.
pub type SybilRateLimited = DirectoryError;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Collapse an iterable of port numbers into sorted inclusive ranges.
pub fn ports_to_ranges(ports: &[u16]) -> Vec<(u16, u16)> {
    let mut ordered: Vec<u16> = ports.iter().copied().filter(|&p| p > 0).collect();
    ordered.sort_unstable();
    ordered.dedup();
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for port in ordered {
        if let Some(last) = ranges.last_mut() {
            if port == last.1 + 1 {
                last.1 = port;
                continue;
            }
        }
        ranges.push((port, port));
    }
    ranges
}

fn encode_ext_bandwidth(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn encode_ext_exit_ports(ranges: &[(u16, u16)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + ranges.len() * 4);
    out.extend_from_slice(&(ranges.len() as u16).to_be_bytes());
    for (lo, hi) in ranges {
        out.extend_from_slice(&lo.to_be_bytes());
        out.extend_from_slice(&hi.to_be_bytes());
    }
    out
}

fn encode_ext_family(identities: &[[u8; KEY_LEN]]) -> Vec<u8> {
    let mut sorted: Vec<[u8; KEY_LEN]> = identities.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::with_capacity(sorted.len() * KEY_LEN);
    for k in sorted {
        out.extend_from_slice(&k);
    }
    out
}

fn parse_exit_ports(raw: &[u8]) -> Result<Vec<(u16, u16)>, DirectoryError> {
    if raw.len() < 2 {
        return Err(DirectoryError::DescriptorMalformed("exit port summary truncated".to_string()));
    }
    let count = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if raw.len() != 2 + 4 * count {
        return Err(DirectoryError::DescriptorMalformed("exit port summary length mismatch".to_string()));
    }
    let mut ranges = Vec::with_capacity(count);
    let mut previous_hi: u16 = 0;
    for i in 0..count {
        let off = 2 + 4 * i;
        let lo = u16::from_be_bytes([raw[off], raw[off + 1]]);
        let hi = u16::from_be_bytes([raw[off + 2], raw[off + 3]]);
        if lo < 1 || hi < lo || lo <= previous_hi {
            return Err(DirectoryError::DescriptorMalformed(
                "exit port ranges must be sorted, non-empty and non-overlapping".to_string(),
            ));
        }
        previous_hi = hi;
        ranges.push((lo, hi));
    }
    Ok(ranges)
}

/// A grouping key for a host's address block (see `subnet_key`).
///
/// `pub(crate)`: also used by `consensus.rs`, which carries each
/// authority's own observed subnet per relay as part of its signed vote
/// (see `Vote::entries`), so a client can tell whether two relays are
/// actually on the same network without trusting either relay's own
/// self-declared `host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubnetKey {
    V4([u8; 2]),
    V6([u8; 4]),
}

/// Return `host`'s address-block grouping key, or `None` if it isn't a plain
/// IPv4/IPv6 literal (a hostname stays unclassifiable and unrestricted).
/// `DEFAULT_SUBNET_PREFIX_V4`/`_V6` (16 and 32 bits) are exactly 2 and 4
/// whole octets, so the grouping key is simply that many leading octets.
fn subnet_key(host: &str) -> Option<SubnetKey> {
    debug_assert_eq!(DEFAULT_SUBNET_PREFIX_V4, 16);
    debug_assert_eq!(DEFAULT_SUBNET_PREFIX_V6, 32);
    match host.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(SubnetKey::V4([o[0], o[1]]))
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            Some(SubnetKey::V6([o[0], o[1], o[2], o[3]]))
        }
    }
}

fn now_unix() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

// ---------------------------------------------------------------------------
// RelayDescriptor
// ---------------------------------------------------------------------------

/// A relay's self-signed record: who it is, where, and what it will do.
///
/// The signature covers every field (see [`RelayDescriptor::signing_payload`]).
#[derive(Debug, Clone, PartialEq)]
pub struct RelayDescriptor {
    pub identity_public: [u8; KEY_LEN],
    pub static_public: [u8; KEY_LEN],
    pub host: String,
    pub port: u16,
    pub roles: Vec<String>,
    pub not_before: f64,
    pub not_after: f64,
    pub signature: Vec<u8>,
    pub version: u32,
    /// v2 only: `(type, value)` pairs sorted by type, all signed.
    pub extensions: Vec<(u8, Vec<u8>)>,
}

/// Optional extensions for [`RelayDescriptor::create`], mirroring Python's
/// keyword-only arguments.
#[derive(Debug, Clone, Default)]
pub struct CreateOptions {
    pub bandwidth: Option<u64>,
    pub exit_ports: Option<Vec<u16>>,
    pub family: Option<Vec<[u8; KEY_LEN]>>,
    pub pq_kem_public: Option<Vec<u8>>,
    pub extra_extensions: Vec<(u8, Vec<u8>)>,
    pub version: Option<u32>,
}

impl RelayDescriptor {
    pub fn extension(&self, ext_type: u8) -> Option<&[u8]> {
        self.extensions.iter().find(|(t, _)| *t == ext_type).map(|(_, v)| v.as_slice())
    }

    /// Advertised bytes/second, or 0 if not advertised.
    pub fn bandwidth(&self) -> u64 {
        match self.extension(EXT_BANDWIDTH) {
            Some(raw) if raw.len() == 8 => u64::from_be_bytes(raw.try_into().unwrap()),
            _ => 0,
        }
    }

    /// Accepted TCP port ranges, or `None` when unknown.
    pub fn exit_port_ranges(&self) -> Option<Vec<(u16, u16)>> {
        let raw = self.extension(EXT_EXIT_PORTS)?;
        Some(parse_exit_ports(raw).unwrap_or_default())
    }

    /// Identities this relay *declares* as family (not necessarily mutual).
    pub fn family(&self) -> Vec<[u8; KEY_LEN]> {
        match self.extension(EXT_FAMILY) {
            Some(raw) if !raw.is_empty() && raw.len() % KEY_LEN == 0 => {
                raw.chunks(KEY_LEN).map(|c| c.try_into().unwrap()).collect()
            }
            _ => Vec::new(),
        }
    }

    /// Decoded `EXT_REACHABILITY`, or `None` for a directly reachable relay.
    pub fn reachability(&self) -> Option<Reachability> {
        let raw = self.extension(EXT_REACHABILITY)?;
        decode_reachability(raw).ok()
    }

    /// The relay's advertised ML-KEM-768 encapsulation key, or `None`.
    pub fn pq_kem_public(&self) -> Option<&[u8]> {
        match self.extension(EXT_PQ_KEM) {
            Some(raw) if raw.len() == PQ_KEM_LEN => Some(raw),
            _ => None,
        }
    }

    /// Whether this relay is only reachable via hole-punching.
    pub fn behind_nat(&self) -> bool {
        self.extension(EXT_REACHABILITY).is_some()
    }

    /// `Some(true)`/`Some(false)` from the port summary, `None` if unknown.
    pub fn allows_exit_port(&self, port: u16) -> Option<bool> {
        let ranges = self.exit_port_ranges()?;
        Some(ranges.iter().any(|&(lo, hi)| lo <= port && port <= hi))
    }

    /// The exact bytes the signature covers (everything but the signature).
    pub fn signing_payload(&self) -> Vec<u8> {
        if self.version == DESCRIPTOR_VERSION_2 {
            return self.signing_payload_v2();
        }
        let host = self.host.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(b"allium-descriptor-v1");
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host);
        out.extend_from_slice(&(self.port).to_be_bytes());
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out.extend_from_slice(&self.identity_public);
        out.extend_from_slice(&self.static_public);
        out.extend_from_slice(sorted_roles(&self.roles).as_bytes());
        out
    }

    fn signing_payload_v2(&self) -> Vec<u8> {
        let host = self.host.as_bytes();
        let roles = sorted_roles(&self.roles);
        let roles = roles.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(b"allium-descriptor-v2");
        out.extend_from_slice(&self.identity_public);
        out.extend_from_slice(&self.static_public);
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host);
        out.extend_from_slice(&(self.port).to_be_bytes());
        out.extend_from_slice(&(roles.len() as u16).to_be_bytes());
        out.extend_from_slice(roles);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out.push(self.extensions.len() as u8);
        for (ext_type, value) in &self.extensions {
            out.push(*ext_type);
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    /// Validate version and extension block (not the signature).
    pub fn check_structure(&self) -> Result<(), DirectoryError> {
        if self.version != DESCRIPTOR_VERSION_1 && self.version != DESCRIPTOR_VERSION_2 {
            return Err(DirectoryError::DescriptorMalformed(format!("unknown descriptor version {}", self.version)));
        }
        if self.version == DESCRIPTOR_VERSION_1 {
            if !self.extensions.is_empty() {
                return Err(DirectoryError::DescriptorMalformed("a v1 descriptor cannot carry extensions".to_string()));
            }
            return Ok(());
        }
        if self.extensions.len() > MAX_EXTENSIONS {
            return Err(DirectoryError::DescriptorMalformed(format!("more than {MAX_EXTENSIONS} extensions")));
        }
        let mut previous: i32 = -1;
        for (ext_type, value) in &self.extensions {
            let ext_type_i = *ext_type as i32;
            if ext_type_i <= previous {
                return Err(DirectoryError::DescriptorMalformed("extension types must be strictly increasing".to_string()));
            }
            previous = ext_type_i;
            if value.len() > MAX_EXTENSION_LEN {
                return Err(DirectoryError::DescriptorMalformed(format!("extension {ext_type} is too long")));
            }
            if *ext_type == EXT_BANDWIDTH && value.len() != 8 {
                return Err(DirectoryError::DescriptorMalformed("bandwidth extension must be 8 bytes".to_string()));
            }
            if *ext_type == EXT_EXIT_PORTS {
                parse_exit_ports(value)?;
            }
            if *ext_type == EXT_PQ_KEM && value.len() != PQ_KEM_LEN {
                return Err(DirectoryError::DescriptorMalformed(format!("ML-KEM key must be {PQ_KEM_LEN} bytes")));
            }
            if *ext_type == EXT_REACHABILITY {
                decode_reachability(value)
                    .map_err(|e: NatError| DirectoryError::DescriptorMalformed(format!("bad reachability extension: {e}")))?;
            }
            if *ext_type == EXT_FAMILY {
                if value.len() % KEY_LEN != 0 || value.len() / KEY_LEN > MAX_FAMILY {
                    return Err(DirectoryError::DescriptorMalformed(format!(
                        "family extension must be up to {MAX_FAMILY} 32-byte identities"
                    )));
                }
                let members: Vec<&[u8]> = value.chunks(KEY_LEN).collect();
                let mut sorted_unique: Vec<&[u8]> = members.clone();
                sorted_unique.sort_unstable();
                sorted_unique.dedup();
                if members != sorted_unique {
                    return Err(DirectoryError::DescriptorMalformed("family members must be sorted and unique".to_string()));
                }
                if members.iter().any(|m| *m == self.identity_public) {
                    return Err(DirectoryError::DescriptorMalformed("a relay cannot list itself as family".to_string()));
                }
            }
        }
        Ok(())
    }

    /// Whether the descriptor is inside its validity window.
    pub fn is_valid_at(&self, now: Option<f64>) -> bool {
        let now = now.unwrap_or_else(now_unix);
        self.not_before - MAX_DESCRIPTOR_CLOCK_SKEW <= now && now <= self.not_after
    }

    /// Check the self-signature.
    pub fn verify(&self, ops: &Ed25519Ops) -> Result<(), DirectoryError> {
        if self.identity_public.len() != KEY_LEN {
            return Err(DirectoryError::SignatureInvalid(format!("identity key must be {KEY_LEN} bytes")));
        }
        if self.static_public.len() != KEY_LEN {
            return Err(DirectoryError::SignatureInvalid(format!("static key must be {KEY_LEN} bytes")));
        }
        self.check_structure()?;
        if self.signature.len() != SIG_LEN {
            return Err(DirectoryError::SignatureInvalid("descriptor signature did not verify".to_string()));
        }
        let mut sig = [0u8; SIG_LEN];
        sig.copy_from_slice(&self.signature);
        if !(ops.verify)(&self.identity_public, &self.signing_payload(), &sig) {
            return Err(DirectoryError::SignatureInvalid("descriptor signature did not verify".to_string()));
        }
        Ok(())
    }

    /// Mint and sign a descriptor from a relay's Ed25519 private key.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        ops: &Ed25519Ops,
        identity_private: &[u8; KEY_LEN],
        static_public: &[u8; KEY_LEN],
        host: &str,
        port: u16,
        roles: &[&str],
        lifetime: f64,
        now: Option<f64>,
        options: CreateOptions,
    ) -> Result<RelayDescriptor, DirectoryError> {
        let now = now.unwrap_or_else(now_unix);
        let identity_public = (ops.public_of)(identity_private);
        let mut extensions: Vec<(u8, Vec<u8>)> = Vec::new();
        if let Some(bandwidth) = options.bandwidth {
            extensions.push((EXT_BANDWIDTH, encode_ext_bandwidth(bandwidth)));
        }
        if let Some(ports) = &options.exit_ports {
            extensions.push((EXT_EXIT_PORTS, encode_ext_exit_ports(&ports_to_ranges(ports))));
        }
        if let Some(family) = &options.family {
            let members: Vec<[u8; KEY_LEN]> = family.iter().copied().filter(|m| *m != identity_public).collect();
            if !members.is_empty() {
                extensions.push((EXT_FAMILY, encode_ext_family(&members)));
            }
        }
        if let Some(pq) = &options.pq_kem_public {
            extensions.push((EXT_PQ_KEM, pq.clone()));
        }
        for (t, v) in &options.extra_extensions {
            extensions.push((*t, v.clone()));
        }
        extensions.sort_by_key(|(t, _)| *t);
        let version = options.version.unwrap_or(CURRENT_DESCRIPTOR_VERSION);
        if version == DESCRIPTOR_VERSION_1 && !extensions.is_empty() {
            return Err(DirectoryError::DescriptorMalformed("a v1 descriptor cannot carry extensions".to_string()));
        }
        let unsigned = RelayDescriptor {
            identity_public,
            static_public: *static_public,
            host: host.to_string(),
            port,
            roles: roles.iter().map(|s| s.to_string()).collect(),
            not_before: now,
            not_after: now + lifetime,
            signature: Vec::new(),
            version,
            extensions,
        };
        unsigned.check_structure()?;
        let signature = (ops.sign)(identity_private, &unsigned.signing_payload());
        Ok(RelayDescriptor { signature: signature.to_vec(), ..unsigned })
    }

    /// The relay's `(host, port)`.
    pub fn endpoint(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }
}

fn sorted_roles(roles: &[String]) -> String {
    let mut r: Vec<&str> = roles.iter().map(|s| s.as_str()).collect();
    r.sort_unstable();
    r.join(",")
}

impl fmt::Display for RelayDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RelayDescriptor(v{} {}:{}, roles={:?}, valid_until={:.0})",
            self.version, self.host, self.port, self.roles, self.not_after
        )
    }
}

// ---------------------------------------------------------------------------
// Route RNG (see module docs: seeded path is a documented deviation)
// ---------------------------------------------------------------------------

/// A small, reproducible PRNG for the seeded (test-only) route-selection
/// path -- NOT a port of Python's seeded `random.Random`/Mersenne Twister
/// (see module docs). splitmix64.
struct SeededRng {
    state: u64,
}
impl SeededRng {
    fn new(seed: u64) -> SeededRng {
        SeededRng { state: seed }
    }
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn random(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn choice_index(&mut self, len: usize) -> usize {
        (self.next_u64() as usize) % len
    }
}

enum RouteRng {
    Seeded(SeededRng),
    Secure,
}
impl RouteRng {
    fn new(seed: Option<u64>) -> RouteRng {
        match seed {
            Some(s) => RouteRng::Seeded(SeededRng::new(s)),
            None => RouteRng::Secure,
        }
    }
    fn random(&mut self) -> Result<f64, DirectoryError> {
        match self {
            RouteRng::Seeded(r) => Ok(r.random()),
            RouteRng::Secure => {
                let mut buf = [0u8; 8];
                secure_random(&mut buf)?;
                Ok((u64::from_be_bytes(buf) >> 11) as f64 / (1u64 << 53) as f64)
            }
        }
    }
    fn choice_index(&mut self, len: usize) -> Result<usize, DirectoryError> {
        match self {
            RouteRng::Seeded(r) => Ok(r.choice_index(len)),
            RouteRng::Secure => {
                let mut buf = [0u8; 8];
                secure_random(&mut buf)?;
                Ok((u64::from_be_bytes(buf) as usize) % len)
            }
        }
    }
}

fn secure_random(buf: &mut [u8]) -> Result<(), DirectoryError> {
    crate::osrand::os_random(buf).map_err(|e| DirectoryError::Generic(e.to_string()))
}

// ---------------------------------------------------------------------------
// Directory
// ---------------------------------------------------------------------------

/// A verifying store of relay descriptors.
pub struct Directory {
    authorities: std::collections::HashSet<[u8; KEY_LEN]>,
    clock: Box<dyn Fn() -> f64 + Send>,
    by_identity: HashMap<[u8; KEY_LEN], RelayDescriptor>,
    max_new_identities_per_subnet: Option<u32>,
    subnet_window_seconds: f64,
    max_descriptor_lifetime: Option<f64>,
    subnet_new_identity_log: HashMap<SubnetKey, Vec<f64>>,
    /// The address block a descriptor's
    /// identity was actually seen publishing from (`publish_from`'s
    /// `source_addr`, the verified peer address of the directory
    /// circuit), keyed by identity. Both anti-Sybil defenses --
    /// `check_subnet_rate` and `select_take`'s `enforce_subnet_diversity`
    /// -- prefer this over the self-declared `descriptor.host` when it's
    /// available, since a relay's own descriptor is just another claim an
    /// operator running many "identities" can lie about. Updated on every
    /// publish that supplies a classifiable source address; never cleared,
    /// so a since-removed identity's last-known subnet lingers harmlessly
    /// (same non-cleanup precedent as `measured_bandwidth` below).
    verified_subnet: HashMap<[u8; KEY_LEN], SubnetKey>,
    measured_bandwidth: HashMap<[u8; KEY_LEN], u64>,
    /// Security audit fix (2026-09-26, finding #5 -- no vetting before
    /// self-declaring "guard"): wall-clock time this identity was first
    /// seen (self-populated on every publish, or seeded externally via
    /// [`Self::set_first_seen`] from a caller that persists it across
    /// [`Directory`] rebuilds -- this object's own lifetime is usually one
    /// fetch cycle, so without an external seed this is only ever "first
    /// seen by *this* `Directory` instance"). Never cleared, same
    /// non-cleanup precedent as `measured_bandwidth` above.
    first_seen: HashMap<[u8; KEY_LEN], f64>,
    /// When set, [`Self::select_route`]'s *unpinned* guard pick (never an
    /// explicit `preferred_guard`, which already carries its own trust --
    /// see the doc on `select_route`) is restricted to guards whose
    /// `first_seen` age is at least this many seconds. `None` (the
    /// default) disables the check entirely, matching every other
    /// existing `Directory` the way this codebase's tests already
    /// construct one.
    min_guard_age_seconds: Option<f64>,
    ops: Ed25519Ops,
}

/// Constructor options for [`Directory::new`], mirroring Python's
/// keyword-only `__init__` arguments.
pub struct DirectoryOptions {
    pub authorities: Vec<[u8; KEY_LEN]>,
    pub clock: Option<Box<dyn Fn() -> f64 + Send>>,
    pub max_new_identities_per_subnet: Option<u32>,
    pub subnet_window_seconds: f64,
    pub max_descriptor_lifetime: Option<f64>,
    /// See [`Directory`]'s `min_guard_age_seconds` field doc. `None`
    /// (default) disables the check, preserving every existing caller's
    /// behavior; a live deployment opts in explicitly.
    pub min_guard_age_seconds: Option<f64>,
    pub ops: Ed25519Ops,
}
impl Default for DirectoryOptions {
    fn default() -> DirectoryOptions {
        DirectoryOptions {
            authorities: Vec::new(),
            clock: None,
            max_new_identities_per_subnet: Some(32),
            subnet_window_seconds: 3600.0,
            max_descriptor_lifetime: Some(MAX_DESCRIPTOR_LIFETIME),
            min_guard_age_seconds: None,
            ops: Ed25519Ops::real(),
        }
    }
}

impl Directory {
    pub fn new(options: DirectoryOptions) -> Result<Directory, DirectoryError> {
        if let Some(m) = options.max_new_identities_per_subnet {
            if m < 1 {
                return Err(DirectoryError::Generic(format!(
                    "max_new_identities_per_subnet must be at least 1 (or None to disable), got {m}"
                )));
            }
        }
        if let Some(m) = options.max_descriptor_lifetime {
            if m <= 0.0 {
                return Err(DirectoryError::Generic(format!(
                    "max_descriptor_lifetime must be positive (or None to disable), got {m}"
                )));
            }
        }
        Ok(Directory {
            authorities: options.authorities.into_iter().collect(),
            clock: options.clock.unwrap_or_else(|| Box::new(now_unix)),
            by_identity: HashMap::new(),
            max_new_identities_per_subnet: options.max_new_identities_per_subnet,
            subnet_window_seconds: options.subnet_window_seconds,
            max_descriptor_lifetime: options.max_descriptor_lifetime,
            subnet_new_identity_log: HashMap::new(),
            verified_subnet: HashMap::new(),
            measured_bandwidth: HashMap::new(),
            first_seen: HashMap::new(),
            min_guard_age_seconds: options.min_guard_age_seconds,
            ops: options.ops,
        })
    }

    pub fn set_measured_bandwidth(&mut self, measurements: &[([u8; KEY_LEN], u64)]) {
        self.measured_bandwidth = measurements.iter().map(|(k, v)| (*k, *v)).collect();
    }

    /// Seed `first_seen` from a caller-maintained, externally persisted
    /// registry (this `Directory` object's own lifetime is normally one
    /// fetch cycle -- see the field's doc). Entries for identities this
    /// directory has not published yet are harmless no-ops until it does.
    pub fn set_first_seen(&mut self, entries: impl IntoIterator<Item = ([u8; KEY_LEN], f64)>) {
        self.first_seen = entries.into_iter().collect();
    }

    /// A snapshot of `first_seen`, for a caller to merge into its own
    /// persistent registry so this history survives past this `Directory`
    /// object's lifetime (see [`Self::set_first_seen`]).
    pub fn first_seen_snapshot(&self) -> HashMap<[u8; KEY_LEN], f64> {
        self.first_seen.clone()
    }

    /// Whether `d` has been observed long enough to be picked as an
    /// *unpinned* guard -- see `min_guard_age_seconds`'s doc. Always `true`
    /// when the check is disabled.
    fn guard_eligible(&self, d: &RelayDescriptor) -> bool {
        match self.min_guard_age_seconds {
            None => true,
            Some(min_age) => self.first_seen.get(&d.identity_public).is_some_and(|first| (self.clock)() - first >= min_age),
        }
    }

    /// The bandwidth weight `select_route` gives `descriptor`.
    pub fn selection_weight(&self, descriptor: &RelayDescriptor) -> u64 {
        if let Some(measured) = self.measured_bandwidth.get(&descriptor.identity_public) {
            return (*measured).max(1);
        }
        let advertised = descriptor.bandwidth();
        if advertised == 0 {
            return UNMEASURED_BANDWIDTH_WEIGHT;
        }
        advertised.min(MAX_SELF_REPORTED_BANDWIDTH).max(1)
    }

    /// Identities in `descriptor`'s *effective* family: itself, plus every
    /// live relay it declares that declares it back.
    pub fn family_of(&self, descriptor: &RelayDescriptor) -> std::collections::HashSet<[u8; KEY_LEN]> {
        let mut members = std::collections::HashSet::new();
        members.insert(descriptor.identity_public);
        for identity in descriptor.family() {
            if let Some(other) = self.get(&identity) {
                if other.family().contains(&descriptor.identity_public) {
                    members.insert(identity);
                }
            }
        }
        members
    }

    pub fn authorities(&self) -> &std::collections::HashSet<[u8; KEY_LEN]> {
        &self.authorities
    }

    fn check_subnet_rate(&mut self, descriptor: &RelayDescriptor, source_addr: Option<&str>, now: f64) -> Result<(), DirectoryError> {
        let limit = match self.max_new_identities_per_subnet {
            Some(l) => l as usize,
            None => return Ok(()),
        };
        if self.by_identity.contains_key(&descriptor.identity_public) {
            return Ok(());
        }
        // Classify by the verified source
        // address of this publish connection when we have one, never by
        // the self-declared `descriptor.host` alone -- otherwise a single
        // operator can mint unlimited "new identities" past this limiter
        // just by writing a different host string into each self-signed
        // descriptor. Falls back to `descriptor.host` only when no source
        // address was supplied (local/offline re-verification, e.g.
        // `fetch_relay_directory`), which never was network-authenticated
        // to begin with.
        let subnet = match subnet_key(source_addr.unwrap_or(&descriptor.host)) {
            Some(s) => s,
            None => return Ok(()),
        };
        let window_start = now - self.subnet_window_seconds;
        let log = self.subnet_new_identity_log.entry(subnet).or_default();
        log.retain(|t| *t > window_start);
        if log.len() >= limit {
            return Err(DirectoryError::SybilRateLimited(format!(
                "this address block has already published {} new identities in the last {}s (limit {limit}); this is not a rotation of a known identity",
                log.len(),
                self.subnet_window_seconds
            )));
        }
        log.push(now);
        Ok(())
    }

    /// Verify and store `descriptor`. Returns whether it was accepted (`false`
    /// only for a stale/older record for an identity already held).
    ///
    /// Equivalent to [`Self::publish_from`] with no known source address --
    /// prefer that when one is actually available (see its doc).
    pub fn publish(&mut self, descriptor: RelayDescriptor) -> Result<bool, DirectoryError> {
        self.publish_from(descriptor, None)
    }

    /// Like [`Self::publish`], but `source_addr` is the verified peer
    /// address this descriptor's publish request actually arrived from --
    /// e.g. the one-hop directory circuit's own registered peer address,
    /// which a client cannot forge without completing a real (and, with
    /// `require_return_routability`, cookie-verified) handshake from that
    /// address. Used instead of the self-declared `descriptor.host` for
    /// this directory's anti-Sybil subnet checks;
    /// pass `None` only when no such address exists (a purely local
    /// re-verification of an already-vetted descriptor, e.g.
    /// `fetch_relay_directory`).
    pub fn publish_from(&mut self, descriptor: RelayDescriptor, source_addr: Option<&str>) -> Result<bool, DirectoryError> {
        let now = self.validate_descriptor(&descriptor)?;
        self.check_subnet_rate(&descriptor, source_addr, now)?;
        if let Some(existing) = self.by_identity.get(&descriptor.identity_public) {
            if existing.not_before > descriptor.not_before {
                return Ok(false);
            }
        }
        if let Some(subnet) = source_addr.and_then(subnet_key) {
            self.verified_subnet.insert(descriptor.identity_public, subnet);
        }
        self.first_seen.entry(descriptor.identity_public).or_insert(now);
        self.by_identity.insert(descriptor.identity_public, descriptor);
        Ok(true)
    }

    /// Shared prefix of [`Self::publish_from`]/[`Self::publish_verified`]:
    /// signature, trusted-authority membership (if configured), and
    /// lifetime/expiry checks. Returns the current clock reading, which
    /// both callers need next.
    fn validate_descriptor(&self, descriptor: &RelayDescriptor) -> Result<f64, DirectoryError> {
        descriptor.verify(&self.ops)?;
        if !self.authorities.is_empty() && !self.authorities.contains(&descriptor.identity_public) {
            return Err(DirectoryError::SignatureInvalid("descriptor identity is not a trusted directory authority".to_string()));
        }
        if let Some(max_lifetime) = self.max_descriptor_lifetime {
            let lifetime = descriptor.not_after - descriptor.not_before;
            if lifetime > max_lifetime {
                return Err(DirectoryError::DescriptorLifetimeTooLong(format!(
                    "descriptor for {}:{} claims a {lifetime}s validity window, longer than the {max_lifetime}s this directory accepts",
                    descriptor.host, descriptor.port
                )));
            }
        }
        let now = (self.clock)();
        if !descriptor.is_valid_at(Some(now)) {
            return Err(DirectoryError::DescriptorExpired(format!(
                "descriptor for {}:{} is outside its validity window",
                descriptor.host, descriptor.port
            )));
        }
        Ok(now)
    }

    /// Verify and store `descriptor` using a quorum-verified subnet
    /// (aggregated across a quorum of authorities' own votes, via
    /// `consensus::compute_consensus`), rather than a raw per-connection
    /// source address.
    ///
    /// This is what [`fetch_relay_directory`] uses: it has no live network
    /// connection to each relay to observe an address from directly, the
    /// way an authority does at PUBLISH time -- only the quorum-of-
    /// authorities' own independent observations, each carried in their
    /// signed vote and aggregated by [`crate::consensus::compute_consensus`]
    /// before this is ever called. A single authority's claim alone is
    /// never trusted, matching the same Byzantine-tolerance already
    /// applied to descriptor digests and measured bandwidth.
    ///
    /// Unlike [`Self::publish_from`], this never applies
    /// [`Self::check_subnet_rate`]: that mechanism bounds how fast an
    /// authority accepts brand-new identities live over the wire, which
    /// has no meaning when merely reconstructing an already-quorum-agreed
    /// view of the network.
    pub(crate) fn publish_verified(&mut self, descriptor: RelayDescriptor, verified_subnet: Option<SubnetKey>) -> Result<bool, DirectoryError> {
        let now = self.validate_descriptor(&descriptor)?;
        if let Some(existing) = self.by_identity.get(&descriptor.identity_public) {
            if existing.not_before > descriptor.not_before {
                return Ok(false);
            }
        }
        if let Some(subnet) = verified_subnet {
            self.verified_subnet.insert(descriptor.identity_public, subnet);
        }
        self.first_seen.entry(descriptor.identity_public).or_insert(now);
        self.by_identity.insert(descriptor.identity_public, descriptor);
        Ok(true)
    }

    /// Drop a relay by identity key, returning whether it was present.
    pub fn remove(&mut self, identity_public: &[u8; KEY_LEN]) -> bool {
        self.by_identity.remove(identity_public).is_some()
    }

    /// Drop expired descriptors, returning how many were removed.
    pub fn prune(&mut self) -> usize {
        let now = (self.clock)();
        let stale: Vec<[u8; KEY_LEN]> = self
            .by_identity
            .iter()
            .filter(|(_, d)| !d.is_valid_at(Some(now)))
            .map(|(k, _)| *k)
            .collect();
        for k in &stale {
            self.by_identity.remove(k);
        }
        stale.len()
    }

    /// Return a live descriptor for an identity, or `None`.
    pub fn get(&self, identity_public: &[u8; KEY_LEN]) -> Option<&RelayDescriptor> {
        let d = self.by_identity.get(identity_public)?;
        if !d.is_valid_at(Some((self.clock)())) {
            return None;
        }
        Some(d)
    }

    /// Live descriptors whose roles include `role`, sorted by endpoint.
    pub fn by_role(&self, role: &str) -> Vec<&RelayDescriptor> {
        let now = (self.clock)();
        let mut found: Vec<&RelayDescriptor> = self
            .by_identity
            .values()
            .filter(|d| d.roles.iter().any(|r| r == role) && d.is_valid_at(Some(now)))
            .collect();
        found.sort_by(|a, b| a.endpoint().cmp(&b.endpoint()));
        found
    }

    /// Every live descriptor, sorted by endpoint.
    pub fn all(&self) -> Vec<&RelayDescriptor> {
        let now = (self.clock)();
        let mut found: Vec<&RelayDescriptor> = self.by_identity.values().filter(|d| d.is_valid_at(Some(now))).collect();
        found.sort_by(|a, b| a.endpoint().cmp(&b.endpoint()));
        found
    }

    pub fn len(&self) -> usize {
        self.all().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `d`'s address-block grouping key for subnet-diversity purposes:
    /// the verified subnet it was last seen publishing from when known,
    /// falling back to its self-declared `host`
    /// only for a descriptor this directory never saw published (e.g. one
    /// loaded via `publish` with no source address).
    fn subnet_of(&self, d: &RelayDescriptor) -> Option<SubnetKey> {
        self.verified_subnet.get(&d.identity_public).copied().or_else(|| subnet_key(&d.host))
    }

    /// Options for [`Directory::select_route`], mirroring Python's
    /// keyword-only arguments.
    #[allow(clippy::too_many_arguments)]
    pub fn select_route(&self, options: SelectRouteOptions) -> Result<Vec<RelayDescriptor>, DirectoryError> {
        let hops = options.hops;
        if hops < 1 {
            return Err(DirectoryError::Generic(format!("hops must be at least 1, got {hops}")));
        }
        let mut rng = RouteRng::new(options.seed);
        let guards: Vec<&RelayDescriptor> = self.by_role(ROLE_GUARD).into_iter().filter(|d| !d.behind_nat()).collect();
        let exits: Vec<&RelayDescriptor> = self.by_role(ROLE_EXIT);
        let middles: Vec<&RelayDescriptor> = self.by_role(ROLE_MIDDLE);

        let mut chosen: Vec<RelayDescriptor> = Vec::new();
        let mut used: std::collections::HashSet<[u8; KEY_LEN]> = options.exclude_identities.iter().copied().collect();
        let mut used_subnets: std::collections::HashSet<SubnetKey> = std::collections::HashSet::new();

        let mut pinned_guard: Option<RelayDescriptor> = None;
        if let Some(preferred) = options.preferred_guard {
            pinned_guard = guards.iter().find(|d| d.identity_public == preferred).map(|d| (*d).clone());
            if pinned_guard.is_none() && options.require_preferred_guard {
                return Err(DirectoryError::PreferredGuardUnavailable(
                    "preferred guard is not among the currently live guards".to_string(),
                ));
            }
        }
        if let Some(pg) = &pinned_guard {
            if options.require_pq && pg.pq_kem_public().is_none() {
                if options.require_preferred_guard {
                    return Err(DirectoryError::PreferredGuardUnavailable(
                        "preferred guard does not advertise a post-quantum key".to_string(),
                    ));
                }
                pinned_guard = None;
            }
        }
        if let Some(pg) = pinned_guard {
            self.mark_used(&mut used, &pg);
            if let Some(subnet) = self.subnet_of(&pg) {
                used_subnets.insert(subnet);
            }
            chosen.push(pg);
        } else {
            // Security audit fix (2026-09-26, finding #5): a *pinned*
            // preferred guard (handled above) already carries its own
            // trust basis -- typically a previous session's own choice,
            // persisted to disk -- so it is exempt. An unpinned pick,
            // picking a guard for the first time with nothing but its own
            // self-declared "guard" role to go on, is exactly the case
            // this vets: restrict the pool to guards this directory has
            // actually observed for `min_guard_age_seconds`, when set.
            let vetted_guards: Vec<&RelayDescriptor> = guards.iter().copied().filter(|d| self.guard_eligible(d)).collect();
            if vetted_guards.is_empty() && !guards.is_empty() && self.min_guard_age_seconds.is_some() {
                return Err(DirectoryError::Generic(format!(
                    "{} self-declared guard(s) are live, but none has been observed for the required {:.0}s yet -- a brand-new identity cannot claim the guard role on day one; try again once this directory has accumulated guard history",
                    guards.len(),
                    self.min_guard_age_seconds.unwrap(),
                )));
            }
            self.select_take(&options, &mut rng, &mut used, &mut used_subnets, &mut chosen, &vetted_guards, "guard")?;
        }
        for _ in 0..hops.saturating_sub(2) {
            self.select_take(&options, &mut rng, &mut used, &mut used_subnets, &mut chosen, &middles, "middle")?;
        }
        if hops >= 2 {
            self.select_take(&options, &mut rng, &mut used, &mut used_subnets, &mut chosen, &exits, "exit")?;
        }
        Ok(chosen)
    }

    fn mark_used(&self, used: &mut std::collections::HashSet<[u8; KEY_LEN]>, pick: &RelayDescriptor) {
        used.insert(pick.identity_public);
        used.extend(self.family_of(pick));
    }

    fn pick_weighted(&self, options: &SelectRouteOptions, rng: &mut RouteRng, candidates: &[&RelayDescriptor]) -> Result<RelayDescriptor, DirectoryError> {
        if !options.weight_by_bandwidth {
            let idx = rng.choice_index(candidates.len())?;
            return Ok(candidates[idx].clone());
        }
        let weights: Vec<u64> = candidates.iter().map(|d| self.selection_weight(d)).collect();
        let all_same = weights.iter().all(|w| *w == weights[0]);
        if all_same {
            let idx = rng.choice_index(candidates.len())?;
            return Ok(candidates[idx].clone());
        }
        let total: u64 = weights.iter().sum();
        let point = rng.random()? * (total as f64);
        let mut running: u64 = 0;
        for (d, w) in candidates.iter().zip(weights.iter()) {
            running += w;
            if point < running as f64 {
                return Ok((*d).clone());
            }
        }
        Ok(candidates[candidates.len() - 1].clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn select_take(
        &self,
        options: &SelectRouteOptions,
        rng: &mut RouteRng,
        used: &mut std::collections::HashSet<[u8; KEY_LEN]>,
        used_subnets: &mut std::collections::HashSet<SubnetKey>,
        chosen: &mut Vec<RelayDescriptor>,
        pool: &[&RelayDescriptor],
        label: &str,
    ) -> Result<(), DirectoryError> {
        let mut candidates: Vec<&RelayDescriptor> = pool.iter().copied().filter(|d| !used.contains(&d.identity_public)).collect();
        if options.require_pq {
            candidates.retain(|d| d.pq_kem_public().is_some());
        }
        if label == "exit" {
            if let Some(port) = options.exit_port {
                let accepting: Vec<&RelayDescriptor> = candidates.iter().copied().filter(|d| d.allows_exit_port(port) == Some(true)).collect();
                let unknown: Vec<&RelayDescriptor> = candidates.iter().copied().filter(|d| d.allows_exit_port(port).is_none()).collect();
                candidates = if !accepting.is_empty() { accepting } else { unknown };
                if candidates.is_empty() {
                    return Err(DirectoryError::Generic(format!("no live exit accepts port {port}")));
                }
            }
        }
        if candidates.is_empty() {
            return Err(DirectoryError::Generic(format!("no live relay available for the {label} position")));
        }
        if options.enforce_subnet_diversity {
            let diverse: Vec<&RelayDescriptor> = candidates
                .iter()
                .copied()
                .filter(|d| match self.subnet_of(d) {
                    Some(s) => !used_subnets.contains(&s),
                    None => true,
                })
                .collect();
            if !diverse.is_empty() {
                candidates = diverse;
            }
        }
        let pick = self.pick_weighted(options, rng, &candidates)?;
        self.mark_used(used, &pick);
        if let Some(subnet) = self.subnet_of(&pick) {
            used_subnets.insert(subnet);
        }
        chosen.push(pick);
        Ok(())
    }
}

impl fmt::Debug for Directory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Directory(relays={}, authorities={})", self.by_identity.len(), self.authorities.len())
    }
}

// ---------------------------------------------------------------------------
// Directory client: fetching a live relay set from a `--authority`
// ---------------------------------------------------------------------------
//
// Port of `allium_cli.py`'s `_dir_round_trip`/`fetch_relay_directory`.
// `fetch_relay_directory` below implements the full N-of-M signed-vote
// quorum consensus (`crate::consensus`), matching `allium_cli.py` and the
// Client crate's own `dirclient::fetch_relay_directory` -- this used to be
// legacy-FETCH-only here (a real gap: a single compromised/MITM'd
// authority fully controlled the caller's view of the network), and
// `dir_round_trip` itself
// (the one-hop request/reply primitive both the vote and the descriptor
// fetch are built on) is unchanged.
//
// **Written but unverified pending real cargo build** (see the crate's
// top-level README.md): this is `tokio`-free (it reuses `CircuitBuilder`,
// the same synchronous, blocking-socket client `allium-cli`'s `client`
// subcommand already builds its 3-hop circuit with -- see `circuit.rs`'s
// module docs for why that's a deliberate design choice, not an
// oversight), but it has never been run against a live authority in this
// sandbox.

/// Generous ceiling on one directory round trip (one-hop handshake, send,
/// receive), independent of any circuit's own `--timeout`: a directory
/// exchange is a handful of small cells, never a long-lived interactive
/// session. Matches `allium_cli.py`'s `DIR_ROUND_TRIP_TIMEOUT`.
pub const DIR_ROUND_TRIP_TIMEOUT: f64 = 5.0;

/// Open an ephemeral one-hop circuit to `authority_addr`, send one
/// directory-protocol request, and return the reassembled reply bytes.
///
/// Mirrors Python's `_dir_round_trip`: a fresh UDP socket per call (bound to
/// an OS-assigned ephemeral port, closed when this returns), a
/// [`CircuitBuilder`] with one hop named `"authority"` (so `trusted`, if
/// given, pins that hop's identity the same way a client's guard/middle/exit
/// hops are pinned), the request fragmented via
/// [`fragment_message_default`], and the reply reassembled via
/// [`DirReassembler`]. `trusted == None` means `trust_first_use` for this
/// one hop -- exactly as risky as it sounds; see [`fetch_relay_directory`]
/// and `allium-cli`'s `--allow-unpinned-authority` flag, which is the only
/// caller allowed to pass `None` here without the operator having said so
/// explicitly.
///
/// Timeouts match Python exactly: the one-hop handshake gets
/// [`DIR_ROUND_TRIP_TIMEOUT`] (5s) with one retry (two attempts total, via
/// `CircuitBuilder`'s own `retries` parameter); the overall
/// receive-and-reassemble loop gets `max(DIR_ROUND_TRIP_TIMEOUT * 4, 10.0)`
/// (20s) wall-clock, polling `receive` with a `DIR_ROUND_TRIP_TIMEOUT`
/// (5s) timeout each iteration and silently retrying on a bare timeout or a
/// foreign/malformed datagram (matching Python's `except OSError: continue`).
pub fn dir_round_trip(authority_addr: &Addr, trusted: Option<Vec<[u8; KEY_LEN]>>, request_bytes: &[u8]) -> Result<Vec<u8>, DirectoryError> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| DirectoryError::Generic(format!("could not open a UDP socket for the directory round trip: {e}")))?;
    let trust_first_use = trusted.is_none();
    let mut trusted_map: HashMap<String, Vec<[u8; KEY_LEN]>> = HashMap::new();
    if let Some(keys) = trusted {
        trusted_map.insert("authority".to_string(), keys);
    }
    let mut builder = CircuitBuilder::new(
        &sock,
        DEFAULT_CIPHER.to_string(),
        DIR_ROUND_TRIP_TIMEOUT,
        Some(trusted_map),
        trust_first_use,
        false,
        1,
        DEFAULT_SEND_JITTER,
        None,
    )
    .map_err(|e| DirectoryError::Generic(e.to_string()))?;
    builder
        .add_hop("authority", authority_addr.clone(), None, None, None)
        .map_err(|e| DirectoryError::Generic(format!("directory authority handshake failed: {e}")))?;
    let pieces = fragment_message_default(request_bytes);
    collect_reply(
        &mut builder,
        Duration::from_secs_f64((DIR_ROUND_TRIP_TIMEOUT * 4.0).max(10.0)),
        |builder| -> Result<(), DirectoryError> {
            for wire_bytes in &pieces {
                builder
                    .send(wire_bytes, authority_addr)
                    .map_err(|e| DirectoryError::Generic(format!("send to directory authority failed: {e}")))?;
            }
            Ok(())
        },
        // An error is a timeout, or a foreign or malformed datagram: keep waiting.
        |builder, wait| Ok(builder.receive(Some(wait.as_secs_f64())).ok()),
    )?
    .ok_or_else(|| DirectoryError::Generic("directory authority did not answer in time".to_string()))
}

/// Used by [`register_over_circuit`]: poll `builder`
/// for reply fragments until a complete message reassembles or the
/// overall deadline passes. Factored out (2026-09-26, finding MH2) rather
/// than copied a second time.
fn receive_and_reassemble(builder: &CircuitBuilder) -> Result<Vec<u8>, DirectoryError> {
    let mut reassembler = DirReassembler::with_defaults();
    let deadline = Instant::now() + Duration::from_secs_f64((DIR_ROUND_TRIP_TIMEOUT * 4.0).max(10.0));
    loop {
        if Instant::now() >= deadline {
            return Err(DirectoryError::Generic("directory authority did not answer in time".to_string()));
        }
        let raw = match builder.receive(Some(DIR_ROUND_TRIP_TIMEOUT)) {
            Ok(r) => r,
            Err(_) => continue, // timeout, or a foreign/malformed datagram: keep polling
        };
        match reassembler.push(&raw) {
            Ok(Some(message)) => return Ok(message),
            Ok(None) => continue, // more fragments still to come
            Err(e) => return Err(DirectoryError::Generic(format!("malformed directory reply fragment: {e}"))),
        }
    }
}

/// Security audit fix (2026-09-26, finding MH2 -- NAT-rendezvous protocol
/// is entirely plaintext): drive a `REGISTER`/`REGISTERED`/
/// `REGISTER_CONFIRM` exchange with `agent`'s configured introducer over a
/// one-hop onion circuit, instead of `NatAgent`'s original raw-UDP
/// transport. See `Authority::directory::AuthorityService::install_full`'s
/// doc for the matching server-side change and the full rationale (this
/// crate mirrors that dispatch too -- see this module's own
/// `AuthorityService::install_full`).
///
/// `agent` already knows how to build the wire bytes
/// ([`crate::nat::NatAgent::register_message`]) and parse a reply
/// ([`crate::nat::NatAgent::handle`]) -- this only supplies the transport,
/// exactly the same split [`dir_round_trip`] has from
/// [`fetch_relay_directory`]. `trusted` pins the introducer's identity
/// (`None` is `trust_first_use`, as risky as it sounds -- same caveat as
/// [`dir_round_trip`]'s own `trusted` parameter).
pub fn register_over_circuit(agent: &mut crate::nat::NatAgent, trusted: Option<Vec<[u8; KEY_LEN]>>) -> Result<(), DirectoryError> {
    let (register_bytes, introducer_addr) = agent.register_message();
    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| DirectoryError::Generic(format!("could not open a UDP socket for NAT registration: {e}")))?;
    let trust_first_use = trusted.is_none();
    let mut trusted_map: HashMap<String, Vec<[u8; KEY_LEN]>> = HashMap::new();
    if let Some(keys) = trusted {
        trusted_map.insert("introducer".to_string(), keys);
    }
    let mut builder = CircuitBuilder::new(
        &sock,
        DEFAULT_CIPHER.to_string(),
        DIR_ROUND_TRIP_TIMEOUT,
        Some(trusted_map),
        trust_first_use,
        false,
        1,
        DEFAULT_SEND_JITTER,
        None,
    )
    .map_err(|e| DirectoryError::Generic(e.to_string()))?;
    builder
        .add_hop("introducer", introducer_addr.clone(), None, None, None)
        .map_err(|e| DirectoryError::Generic(format!("NAT registration circuit handshake failed: {e}")))?;

    for wire_bytes in fragment_message_default(&register_bytes) {
        builder.send(&wire_bytes, &introducer_addr).map_err(|e| DirectoryError::Generic(format!("send REGISTER failed: {e}")))?;
    }
    let registered_bytes = receive_and_reassemble(&builder)?;

    // `NatAgent::handle` is the same pure `data -> Outgoing` state machine
    // regardless of transport; a *valid* `REGISTERED` reply always produces
    // exactly one `REGISTER_CONFIRM` to send back (see `on_registered`'s
    // doc) -- `handle` itself silently swallows a malformed/rejected
    // reply into an empty `Outgoing` (unchanged, pre-existing behavior),
    // so an empty result here specifically (a `REGISTERED`-shaped message
    // was just received) means that swallowed failure, not "nothing to
    // reply with".
    let confirm_messages = agent.handle(&registered_bytes, &introducer_addr);
    if confirm_messages.is_empty() {
        return Err(DirectoryError::Generic("introducer's REGISTERED reply was rejected (malformed, stale, or for another identity)".to_string()));
    }
    for (bytes, _addr) in confirm_messages {
        for wire_bytes in fragment_message_default(&bytes) {
            builder
                .send(&wire_bytes, &introducer_addr)
                .map_err(|e| DirectoryError::Generic(format!("send REGISTER_CONFIRM failed: {e}")))?;
        }
    }
    Ok(())
}

/// How many times [`fetch_relay_directory`] re-fetches the vote and descriptors when the vote lists
/// relays whose descriptors no longer match (a relay republished between the two fetches).
const DIRECTORY_FETCH_RETRIES: usize = 3;
/// Pause before each such re-fetch, so a relay that is republishing in a burst can settle.
const DIRECTORY_FETCH_RETRY_PAUSE: Duration = Duration::from_millis(400);

/// Ask every authority for its signed vote, one thread each. An authority that gives no usable vote
/// is skipped.
fn fetch_votes(addresses: &[Addr], trusted: &Option<Vec<[u8; KEY_LEN]>>) -> Vec<Vote> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
    std::thread::scope(|scope| {
        let handles: Vec<_> = addresses
            .iter()
            .map(|addr| {
                let trusted = trusted.clone();
                scope.spawn(move || -> Option<Vote> {
                    let reply = dir_round_trip(addr, trusted.clone(), &encode_vote_request()).ok()?;
                    let ops = Ed25519Ops::real();
                    let trust = match &trusted {
                        Some(keys) => Trusted::Keys(keys.as_slice()),
                        None => Trusted::AllowAnySigner,
                    };
                    decode_vote(&reply, trust, now, |pk, sig, msg| (ops.verify)(pk, msg, sig)).ok()
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
    })
}

/// Fetch relay descriptors from the voting authorities in turn, until every relay a quorum of `votes`
/// agrees on has a vote-matching descriptor (normally the first fetch does it).
fn fetch_descriptor_pool(
    addresses: &[Addr],
    trusted: &Option<Vec<[u8; KEY_LEN]>>,
    votes: &[Vote],
    quorum: usize,
) -> Vec<RelayDescriptor> {
    let mut pool: Vec<RelayDescriptor> = Vec::new();
    for addr in addresses {
        match dir_round_trip(addr, trusted.clone(), &encode_fetch_request_default())
            .map_err(|e| e.to_string())
            .and_then(|reply| decode_fetch_reply(&reply).map_err(|e| e.to_string()))
        {
            Ok(fetched) => pool.extend(fetched),
            Err(_) => continue,
        }
        match missing_identities(votes, quorum, &pool) {
            Ok(missing) if missing.is_empty() => break,
            _ => continue,
        }
    }
    pool
}

/// Fetch the current live relay set from one or more directory authorities
/// into a fresh, local [`Directory`], verified against a quorum of signed
/// votes.
///
/// **The problem a single unsigned FETCH has**: descriptors are
/// self-signed, so an authority cannot *forge* a relay -- but a caller that
/// trusts exactly one authority for its view of the network can still be
/// censored (handed only the relays that authority likes) or Sybil-flooded
/// (padded with relays it runs itself), and an attacker who compromises or
/// MITMs that one authority controls the caller's entire view of the
/// network with nothing else to catch it.
///
/// **The fix**: every configured authority is asked (in parallel, one
/// ephemeral one-hop circuit each) for a `VOTE_REPLY` -- a compact,
/// Ed25519-signed list of `(relay identity, descriptor digest, optional
/// bandwidth measurement)` covering everything that authority currently
/// considers live, verified here against the pinned `trusted` key set (or,
/// with no pin, whichever key answers -- exactly as risky as an unpinned
/// single-hop `dir_round_trip` always is). A relay is used only once at
/// least [`default_quorum`] distinct authorities' votes name it with a
/// matching descriptor digest ([`compute_consensus`]), so a minority of
/// compromised/malicious authorities can neither inject relays nor hide
/// one the honest majority lists. Descriptors themselves are still fetched
/// with the ordinary unsigned `FETCH` (cheap, and pointless to forge: a
/// descriptor not named by a quorum of votes, or whose digest doesn't
/// match, is dropped by [`compute_consensus`] regardless of who served it),
/// from each address in turn until every identity a quorum agreed on has a
/// matching descriptor in hand.
///
/// Every returned descriptor is re-verified locally before being trusted
/// (via [`Directory::publish`], which re-checks each descriptor's own
/// Ed25519 signature) on top of the above -- the authority can still omit
/// entries (censor, up to a minority) but cannot forge or alter one it
/// didn't sign the private key for. A descriptor that fails to verify is
/// dropped, not fatal to the whole fetch.
///
/// A lone authority is held to the same rule (a quorum of one). A fetch that
/// gets fewer than a quorum of signed votes fails; there is no unsigned
/// alternative, so losing a vote (or having it withheld) cannot make the
/// caller trust what relays say about their own subnets.
pub fn fetch_relay_directory(addresses: &[Addr], trusted: Option<Vec<[u8; KEY_LEN]>>) -> Result<Directory, DirectoryError> {
    if addresses.is_empty() {
        return Err(DirectoryError::Generic("no directory authority address given".to_string()));
    }

    let quorum = default_quorum(addresses.len() as i64) as usize;
    let mut votes = fetch_votes(addresses, &trusted);
    let distinct_authorities: HashSet<[u8; KEY_LEN]> = votes.iter().map(|v| v.authority).collect();
    if distinct_authorities.len() < quorum {
        return Err(DirectoryError::Generic(format!(
            "no directory consensus: only {} valid authority vote(s), need {quorum} for a quorum",
            distinct_authorities.len()
        )));
    }
    // Descriptors are fetched from the voting authorities in turn, until every relay a
    // quorum agreed on is covered (normally the first fetch does it). Each one is checked
    // against the votes' digests, so the authority that serves them can't substitute its own.
    //
    // A relay that republishes between the vote and the descriptor fetch gets a new
    // descriptor whose digest the (older) vote does not list, so it would be dropped and the
    // result would be a shortened relay list. When the vote lists relays no fetched
    // descriptor matches, fetch a fresh vote and the descriptors again (bounded, with a
    // short pause) so both come from the same moment.
    let mut attempt = 0;
    let (descriptors, measured, verified_subnets): (Vec<RelayDescriptor>, BTreeMap<[u8; KEY_LEN], u64>, BTreeMap<[u8; KEY_LEN], SubnetKey>) = loop {
        let pool = fetch_descriptor_pool(addresses, &trusted, &votes, quorum);
        let unmatched = missing_identities(&votes, quorum, &pool).map(|m| m.len()).unwrap_or(0);
        if unmatched == 0 || attempt >= DIRECTORY_FETCH_RETRIES {
            break compute_consensus(&votes, quorum, &pool).map_err(|e| DirectoryError::Generic(e.to_string()))?;
        }
        attempt += 1;
        std::thread::sleep(DIRECTORY_FETCH_RETRY_PAUSE);
        let fresh = fetch_votes(addresses, &trusted);
        let distinct: HashSet<[u8; KEY_LEN]> = fresh.iter().map(|v| v.authority).collect();
        if distinct.len() < quorum {
            // The refetch lost a quorum; keep the votes we had rather than fail a fetch that worked.
            continue;
        }
        votes = fresh;
    };

    let mut directory = Directory::new(DirectoryOptions::default())?;
    directory.set_measured_bandwidth(&measured.into_iter().collect::<Vec<_>>());
    for descriptor in descriptors {
        let verified_subnet = verified_subnets.get(&descriptor.identity_public).copied();
        // A bad/unverifiable descriptor is dropped, not fatal.
        let _ = directory.publish_verified(descriptor, verified_subnet);
    }
    Ok(directory)
}

// ---------------------------------------------------------------------------
// Authority-side: serving FETCH/PUBLISH over the network
// ---------------------------------------------------------------------------
//
// Port of `allium_cli.py`'s `AuthorityNode.handle_create`/`deliver`/
// `_handle_message`/`_handle_publish`/`_handle_fetch`/`_reply`/`_emit_cell`
// -- the same "composition instead of subclassing" pattern
// [`crate::socksproxy::SocksExit`] already uses to turn a plain
// [`RelayNode`] into a SOCKS-capable exit. [`AuthorityService::install`]
// does the same for the directory protocol: a directory circuit is always
// exactly one hop (the client calls `CircuitBuilder::add_hop` alone, never
// `extend`), so the authority is always the terminal hop, `hop_index = 0`
// -- structurally the one-hop cousin of `SocksExit`'s own hop-2-of-3
// registration.
//
// **Deliberate scope reduction from Python**: only `PUBLISH_REQUEST` and
// `FETCH_REQUEST` are served; `VOTE_REQUEST` and the hidden-service
// `HS_PUBLISH_REQUEST`/`HS_FETCH_REQUEST` message types are not dispatched
// here (Python's `_handle_vote`/`_handle_hs_publish`/`_handle_hs_fetch`).
// Not a live gap in practice: this `AuthorityService` (the Relays crate's
// own copy) is unused by `allium-relay-cli` in production -- the real
// directory-authority role is served by the separate Authority crate's own
// `AuthorityService`, whose `encode_signed_vote` does answer `VOTE_REQUEST`
// (what [`fetch_relay_directory`] above now actually queries). No reply
// pacing (Python's `DIR_REPLY_PACE_EVERY`/`DIR_REPLY_PACE_DELAY`) -- every
// reply fragment is sent back-to-back; fine for a demo-scale directory, a
// real deployment serving many ML-KEM-bearing descriptors would want the
// pacing back.
//
// **Written but unverified pending real cargo build** (see the crate's
// top-level README.md): `tokio`-touching (`spawn_local`), like the rest of
// this crate's async code, and never exercised against a live network in
// this sandbox.

/// Defensive bound on how many directory circuits can be mid-reassembly at
/// once, matching Python's `_MAX_PENDING_DIR_REASSEMBLERS`: a flood of
/// circuits that each send a partial request and never finish would
/// otherwise grow this table without limit.
const MAX_PENDING_DIR_REASSEMBLERS: usize = 256;

/// Composition stand-in for Python's `class AuthorityNode(RelayNode)`.
/// [`AuthorityService::install`] turns a plain [`RelayNode`] into a
/// directory authority backed by `directory`: every one-hop circuit
/// terminating at this relay is auto-registered (like `SocksExit`'s own
/// `post_create_hook`), and a `PUBLISH`/`FETCH` request delivered on it is
/// reassembled (a request or reply can span several cells), dispatched into
/// `directory`, and answered.
pub struct AuthorityService;

impl AuthorityService {
    /// Original entry point: a directory authority that serves only
    /// `PUBLISH`/`FETCH` (relay descriptors), matching every existing
    /// caller. Delegates to [`AuthorityService::install_with_hs`] with no
    /// hidden-service directory, so `HS_PUBLISH_REQUEST`/`HS_FETCH_REQUEST`
    /// go unanswered exactly as they did before this hook existed.
    pub fn install(node: &Rc<RefCell<RelayNode>>, directory: Rc<RefCell<Directory>>) {
        AuthorityService::install_with_hs(node, directory, None);
    }

    /// Like [`AuthorityService::install`], but additionally serves
    /// `HS_PUBLISH_REQUEST`/`HS_FETCH_REQUEST` (Round J) out of
    /// `hs_directory` when one is given -- the wire types this uses
    /// (`crate::dirwire::{encode,decode}_hs_{publish,fetch}_{request,reply}`)
    /// and the storage (`crate::hiddenservice::HiddenServiceDirectory`) both
    /// already existed and were already tested; this is the first thing
    /// that actually drives them over the network. Mirrors
    /// `allium_cli.py`'s `AuthorityNode._handle_hs_publish`/`_handle_hs_fetch`.
    pub fn install_with_hs(node: &Rc<RefCell<RelayNode>>, directory: Rc<RefCell<Directory>>, hs_directory: Option<Rc<RefCell<crate::hiddenservice::HiddenServiceDirectory>>>) {
        AuthorityService::install_full(node, directory, hs_directory, None);
    }

    /// Like [`AuthorityService::install_with_hs`], but additionally serves
    /// NAT-rendezvous `REGISTER`/`REGISTER_CONFIRM` out of `nat_rendezvous`
    /// when one is given.
    ///
    /// Security audit fix (2026-09-26, finding MH2 -- NAT-rendezvous
    /// protocol is entirely plaintext): `nat::NatRendezvous`/`NatAgent`
    /// were always transport-agnostic pure state machines (`handle(data,
    /// peer) -> Outgoing`, no socket of their own), but the only transport
    /// ever wired up for them was a raw, unencrypted UDP datagram straight
    /// to this relay's own bind address -- broadcasting a relay's
    /// permanent identity, bound to its real IP, in the clear on every
    /// registration. Routing `REGISTER`/`REGISTER_CONFIRM` over the same
    /// one-hop onion circuit `PUBLISH`/`FETCH` already use fixes that: the
    /// wire bytes `NatRendezvous`/`NatAgent` already produce are unchanged
    /// (no wire-format redesign), only the transport is -- they now travel
    /// as onion-encrypted circuit payload, indistinguishable on the wire
    /// from any other directory traffic, instead of a raw, recognizably-
    /// magic-prefixed UDP datagram. `PUNCH_REQUEST`/`PUNCH_NOTIFY`/
    /// `PUNCH_REPLY` are out of scope for this fix (the requesting client
    /// there is intentionally anonymous, with no persistent key to
    /// authenticate a circuit with) and are unaffected.
    pub fn install_full(
        node: &Rc<RefCell<RelayNode>>,
        directory: Rc<RefCell<Directory>>,
        hs_directory: Option<Rc<RefCell<crate::hiddenservice::HiddenServiceDirectory>>>,
        nat_rendezvous: Option<Rc<RefCell<crate::nat::NatRendezvous>>>,
    ) {
        let reassemblers: Rc<RefCell<HashMap<u32, DirReassembler>>> = Rc::new(RefCell::new(HashMap::new()));

        let deliver_node = node.clone();
        let deliver_directory = directory;
        let deliver_hs_directory = hs_directory;
        let deliver_nat_rendezvous = nat_rendezvous;
        let deliver_reassemblers = reassemblers;
        node.borrow_mut().deliver_fn = Some(Box::new(move |key, _peeled, payload| {
            AuthorityService::deliver(
                deliver_node.clone(),
                deliver_directory.clone(),
                deliver_hs_directory.clone(),
                deliver_nat_rendezvous.clone(),
                deliver_reassemblers.clone(),
                key.clone(),
                payload.to_vec(),
            );
        }));

        node.borrow_mut().post_create_hook = Some(Box::new(|n, peer_addr, circuit_id| {
            // hop_index = 0: the authority is always the only hop in a
            // directory circuit, unlike an exit's hop_index = 2 of a
            // normal 3-hop app circuit. Best-effort/silent on failure,
            // matching `SocksExit::install`'s own hook.
            let _ = n.register_exit_circuit(peer_addr, circuit_id, 0);
        }));
    }

    fn deliver(
        node: Rc<RefCell<RelayNode>>,
        directory: Rc<RefCell<Directory>>,
        hs_directory: Option<Rc<RefCell<crate::hiddenservice::HiddenServiceDirectory>>>,
        nat_rendezvous: Option<Rc<RefCell<crate::nat::NatRendezvous>>>,
        reassemblers: Rc<RefCell<HashMap<u32, DirReassembler>>>,
        key: CircuitKeyTuple,
        payload: Vec<u8>,
    ) {
        let circuit_id = key.2;
        let message = {
            let mut table = reassemblers.borrow_mut();
            if !table.contains_key(&circuit_id) {
                if table.len() >= MAX_PENDING_DIR_REASSEMBLERS {
                    if let Some(k) = table.keys().next().copied() {
                        table.remove(&k);
                    }
                }
                table.insert(circuit_id, DirReassembler::with_defaults());
            }
            let reassembler = table.get_mut(&circuit_id).expect("just inserted above");
            match reassembler.push(&payload) {
                Ok(Some(message)) => {
                    table.remove(&circuit_id);
                    Some(message)
                }
                Ok(None) => None, // still reassembling
                Err(_) => {
                    table.remove(&circuit_id);
                    None // malformed fragment: drop the whole in-flight request
                }
            }
        };
        let Some(message) = message else { return };

        tokio::task::spawn_local(async move {
            let reply_bytes: Option<Vec<u8>> = if let Ok(descriptor) = decode_publish_request(&message) {
                // `key.0` is this one-hop directory
                // circuit's own verified peer address, not anything the
                // descriptor itself claims -- see `Directory::publish_from`.
                let outcome = directory.borrow_mut().publish_from(descriptor, Some(key.0.as_str()));
                match outcome {
                    Ok(_accepted) => Some(encode_publish_reply(true, "")),
                    Err(e) => Some(encode_publish_reply(false, &e.to_string())),
                }
            } else if decode_fetch_request(&message).is_ok() {
                let descriptors: Vec<RelayDescriptor> = directory.borrow().all().into_iter().cloned().collect();
                encode_fetch_reply(&descriptors).ok()
            } else if let Ok(hs_descriptor) = crate::dirwire::decode_hs_publish_request(&message) {
                // Mirrors `AuthorityNode._handle_hs_publish`: with no
                // `hs_directory` configured (the plain `install` entry
                // point), this shape goes unanswered, exactly like every
                // other unrecognised request -- matching Python's own
                // behavior when `AuthorityNode` is built without hidden-
                // service support.
                hs_directory.as_ref().map(|hsd| match hsd.borrow_mut().publish(hs_descriptor) {
                    Ok(_accepted) => crate::dirwire::encode_hs_publish_reply(true, ""),
                    Err(e) => crate::dirwire::encode_hs_publish_reply(false, &e.to_string()),
                })
            } else if let Ok(blinded_index) = crate::dirwire::decode_hs_fetch_request(&message) {
                // The request carries the time-period-blinded lookup key
                // (`hiddenservice::hs_directory_index`), never the real
                // identity -- see `allium_cli.py`'s `fetch_hs_descriptor`
                // docstring. Look it up the
                // same way it was indexed on publish.
                hs_directory.as_ref().and_then(|hsd| {
                    let index: [u8; 32] = blinded_index.as_slice().try_into().ok()?;
                    crate::dirwire::encode_hs_fetch_reply(hsd.borrow().get_by_blinded_index(&index)).ok()
                })
            } else if crate::nat::is_nat_message(&message) {
                // Security audit fix (2026-09-26, finding MH2): REGISTER/
                // REGISTER_CONFIRM arriving as onion-encrypted circuit
                // payload instead of a raw UDP datagram -- see
                // `AuthorityService::install_full`'s doc. `NatRendezvous`
                // is peer-agnostic transport-wise, so `key`'s own verified
                // peer address (the same one `publish_from` above trusts)
                // is what it uses for the return-routability check
                // `on_register` already performs; no `hs_directory`-style
                // "goes unanswered" fallback is needed here since a
                // message this codebase itself never routes at all when
                // `nat_rendezvous` is `None`.
                nat_rendezvous.as_ref().and_then(|nr| {
                    nr.borrow_mut().handle(&message, &(key.0.clone(), key.1)).into_iter().next().map(|(bytes, _addr)| bytes)
                })
            } else {
                None // neither shape matched: nothing to answer, matches Python's fall-through
            };
            let Some(reply_bytes) = reply_bytes else { return };
            for wire_bytes in fragment_message_default(&reply_bytes) {
                AuthorityService::send_backward(&node, &key, &wire_bytes).await;
            }
        });
    }

    /// Seal one reply fragment in this authority's own layer and send it
    /// back to its one predecessor. Identical in shape to
    /// `SocksExit::send_backward` (both are "one-hop node answers its only
    /// predecessor"), kept as its own copy rather than shared so each stays
    /// self-contained, matching that type's own style.
    async fn send_backward(node: &Rc<RefCell<RelayNode>>, key: &CircuitKeyTuple, payload: &[u8]) {
        let (mut wrapped, incoming_addr, incoming_circuit_id, backward_token) = {
            let mut n = node.borrow_mut();
            let Some(entry) = n.table.by_key.get_mut(key) else { return };
            let incoming_addr = entry.incoming_addr();
            let incoming_circuit_id = entry.incoming_circuit_id();
            let backward_token = entry.backward_token.clone();
            let wrapped = match entry.hop.seal_payload(payload, 0, incoming_addr.clone(), Some(Kind::PAYLOAD), None) {
                Ok(w) => w,
                Err(_) => return,
            };
            (wrapped, incoming_addr, incoming_circuit_id, backward_token)
        };
        if let Some(tok) = &backward_token {
            wrapped.extend_from_slice(tok);
        }
        let outgoing = match seal_into_cell(&wrapped, incoming_circuit_id, Some(Command::Relay)) {
            Ok(c) => c,
            Err(_) => return,
        };
        let _ = RelayNode::send_datagram(node, &outgoing.pack(), &incoming_addr).await;
    }
}

/// Options for [`Directory::select_route`], mirroring Python's keyword-only
/// arguments (see `directory.py`'s docstring for what each one means).
pub struct SelectRouteOptions {
    pub hops: usize,
    pub seed: Option<u64>,
    pub preferred_guard: Option<[u8; KEY_LEN]>,
    pub enforce_subnet_diversity: bool,
    pub require_preferred_guard: bool,
    pub exclude_identities: Vec<[u8; KEY_LEN]>,
    pub exit_port: Option<u16>,
    pub weight_by_bandwidth: bool,
    pub require_pq: bool,
}
impl Default for SelectRouteOptions {
    fn default() -> SelectRouteOptions {
        SelectRouteOptions {
            hops: 3,
            seed: None,
            preferred_guard: None,
            enforce_subnet_diversity: true,
            require_preferred_guard: false,
            exclude_identities: Vec::new(),
            exit_port: None,
            weight_by_bandwidth: true,
            require_pq: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashutil::hmac_sha256;
    use std::collections::HashMap as StdHashMap;
    use std::sync::{Arc, Mutex};

    /// Deterministic, insecure fake `Ed25519Ops` -- the same recording
    /// pattern as `handshake.rs`'s `fake_handshake_ops`/`nat.rs`'s
    /// `recording_fake_ops`.
    /// A process-global (not per-call) registry: `RelayDescriptor::create`
    /// and `Directory`'s own stored `ops` each get their own `fake_ops()`
    /// instance in these tests (there's no way to `Clone` an `Ed25519Ops`,
    /// which holds boxed closures), but a signature made with one instance
    /// must still verify against another -- so the registry itself must be
    /// shared across every `fake_ops()` call, not private to each one.
    fn fake_ops_registry() -> &'static Mutex<StdHashMap<(Vec<u8>, Vec<u8>), [u8; 64]>> {
        static REGISTRY: std::sync::OnceLock<Mutex<StdHashMap<(Vec<u8>, Vec<u8>), [u8; 64]>>> = std::sync::OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(StdHashMap::new()))
    }

    fn fake_ops() -> Ed25519Ops {
        Ed25519Ops {
            sign: Box::new(move |private, message| {
                let public = hmac_sha256(b"dir-test-ed25519-pub", private);
                let mac1 = hmac_sha256(private, message);
                let mac2 = hmac_sha256(private, &mac1);
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(&mac1);
                sig[32..].copy_from_slice(&mac2);
                fake_ops_registry().lock().unwrap().insert((public.to_vec(), message.to_vec()), sig);
                sig
            }),
            verify: Box::new(move |public, message, sig| {
                fake_ops_registry().lock().unwrap().get(&(public.to_vec(), message.to_vec())) == Some(sig)
            }),
            public_of: Box::new(|private| hmac_sha256(b"dir-test-ed25519-pub", private)),
            x25519_generate: Box::new(fake_x25519_generate),
            x25519_public: Box::new(fake_x25519_public),
            x25519_dh: Box::new(fake_x25519_dh),
        }
    }

    fn fake_x25519_public(seed: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
        hmac_sha256(b"dir-test-x25519-pub-fake", seed)
    }
    /// Must be symmetric (`dh(a_priv, b_pub) == dh(b_priv, a_pub)`), same as
    /// real X25519 -- mirrors `nat.rs`'s own `fake_x25519_dh`.
    fn fake_x25519_dh(private: &[u8; KEY_LEN], peer_public: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], NatError> {
        let own_public = fake_x25519_public(private);
        let (a, b) = if own_public <= *peer_public { (own_public, *peer_public) } else { (*peer_public, own_public) };
        let mut buf = a.to_vec();
        buf.extend_from_slice(&b);
        Ok(hmac_sha256(b"dir-test-x25519-dh-fake", &buf))
    }
    fn fake_x25519_generate() -> [u8; KEY_LEN] {
        let mut buf = [0u8; KEY_LEN];
        crate::osrand::os_random(&mut buf).unwrap();
        buf
    }

    fn identity(byte: u8) -> [u8; KEY_LEN] {
        [byte; KEY_LEN]
    }

    fn make_descriptor(ops: &Ed25519Ops, host: &str, port: u16, roles: &[&str], now: f64, identity_private: [u8; KEY_LEN]) -> RelayDescriptor {
        RelayDescriptor::create(ops, &identity_private, &[7u8; KEY_LEN], host, port, roles, DEFAULT_DESCRIPTOR_LIFETIME, Some(now), CreateOptions::default()).unwrap()
    }

    const NOW: f64 = 1_000_000.0;

    #[test]
    fn test_create_produces_a_verifiable_descriptor() {
        let ops = fake_ops();
        let d = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        d.verify(&ops).unwrap();
        assert_eq!(d.identity_public.len(), 32);
        assert!(d.is_valid_at(Some(NOW + 1.0)));
    }

    #[test]
    fn test_signature_covers_the_host() {
        let ops = fake_ops();
        let d = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        let tampered = RelayDescriptor { host: "10.9.9.9".to_string(), ..d };
        assert!(tampered.verify(&ops).is_err());
    }

    #[test]
    fn test_signature_covers_the_port() {
        let ops = fake_ops();
        let d = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        let tampered = RelayDescriptor { port: 9002, ..d };
        assert!(tampered.verify(&ops).is_err());
    }

    #[test]
    fn test_a_foreign_signature_is_rejected() {
        let ops = fake_ops();
        let a = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        let b = make_descriptor(&ops, "10.0.0.2", 9002, &[ROLE_MIDDLE], NOW, identity(2));
        let swapped = RelayDescriptor { signature: b.signature, ..a };
        assert!(swapped.verify(&ops).is_err());
    }

    #[test]
    fn test_v1_descriptor_rejects_extensions() {
        let mut d = RelayDescriptor {
            identity_public: identity(1),
            static_public: identity(2),
            host: "10.0.0.1".to_string(),
            port: 1,
            roles: vec![ROLE_MIDDLE.to_string()],
            not_before: NOW,
            not_after: NOW + 10.0,
            signature: vec![0u8; 64],
            version: DESCRIPTOR_VERSION_1,
            extensions: vec![(EXT_BANDWIDTH, vec![0; 8])],
        };
        assert!(matches!(d.check_structure(), Err(DirectoryError::DescriptorMalformed(_))));
        d.extensions.clear();
        d.check_structure().unwrap();
    }

    #[test]
    fn test_v2_bandwidth_round_trips() {
        let ops = fake_ops();
        let mut opts = CreateOptions::default();
        opts.bandwidth = Some(5_000_000);
        let d = RelayDescriptor::create(&ops, &identity(1), &identity(9), "10.0.0.1", 1, &[ROLE_EXIT], 100.0, Some(NOW), opts).unwrap();
        d.verify(&ops).unwrap();
        assert_eq!(d.bandwidth(), 5_000_000);
    }

    #[test]
    fn test_v2_exit_ports_round_trip_and_allows_exit_port() {
        let ops = fake_ops();
        let mut opts = CreateOptions::default();
        opts.exit_ports = Some(vec![80, 443, 8080]);
        let d = RelayDescriptor::create(&ops, &identity(1), &identity(9), "10.0.0.1", 1, &[ROLE_EXIT], 100.0, Some(NOW), opts).unwrap();
        d.verify(&ops).unwrap();
        assert_eq!(d.allows_exit_port(80), Some(true));
        assert_eq!(d.allows_exit_port(22), Some(false));
    }

    #[test]
    fn test_v2_family_excludes_self() {
        let ops = fake_ops();
        let identity_public = (ops.public_of)(&identity(1));
        let mut opts = CreateOptions::default();
        opts.family = Some(vec![identity(2), identity_public]);
        let d = RelayDescriptor::create(&ops, &identity(1), &identity(9), "10.0.0.1", 1, &[ROLE_EXIT], 100.0, Some(NOW), opts).unwrap();
        d.verify(&ops).unwrap();
        assert_eq!(d.family(), vec![identity(2)]);
    }

    /// A fixed clock reading comfortably inside `[NOW, NOW + lifetime]` even
    /// for a descriptor minted a few seconds after `NOW` (several tests
    /// mint a second descriptor at `NOW + 1`/`NOW + 10` to exercise
    /// rotation) -- not the real wall clock, since every test descriptor's
    /// validity window is minted around `NOW`, nowhere near the real
    /// current time.
    const TEST_CLOCK: f64 = NOW + 1800.0;

    fn make_dir(authorities: Vec<[u8; KEY_LEN]>, ops: Ed25519Ops) -> Directory {
        Directory::new(DirectoryOptions { authorities, ops, clock: Some(Box::new(|| TEST_CLOCK)), ..Default::default() }).unwrap()
    }

    /// A publisher whose clock is a little ahead is listed; one far ahead is not,
    /// and no allowance is made at the other end of the window.
    #[test]
    fn test_a_descriptor_from_a_clock_slightly_ahead_is_accepted() {
        let ops = fake_ops();
        let at = |start: f64| make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], start, identity(1));
        let mut dir = make_dir(vec![], fake_ops());
        assert!(dir.publish(at(TEST_CLOCK + MAX_DESCRIPTOR_CLOCK_SKEW + 1.0)).is_err());
        let ahead = at(TEST_CLOCK + MAX_DESCRIPTOR_CLOCK_SKEW - 1.0);
        assert!(dir.publish(ahead.clone()).unwrap());
        assert!(dir.get(&ahead.identity_public).is_some());
        assert!(!ahead.is_valid_at(Some(ahead.not_after + 1.0)));
    }

    #[test]
    fn test_publish_accepts_and_get_returns_it() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());
        let d = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        assert!(dir.publish(d.clone()).unwrap());
        assert_eq!(dir.get(&d.identity_public).unwrap().host, "10.0.0.1");
    }

    #[test]
    fn test_publish_rejects_expired() {
        let ops = fake_ops();
        let mut dir = Directory::new(DirectoryOptions { ops: fake_ops(), clock: Some(Box::new(|| NOW + 100_000.0)), ..Default::default() }).unwrap();
        let d = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        assert!(matches!(dir.publish(d), Err(DirectoryError::DescriptorExpired(_))));
    }

    #[test]
    fn test_publish_rejects_untrusted_identity_under_authorities() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![identity(99)], fake_ops());
        let d = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        assert!(matches!(dir.publish(d), Err(DirectoryError::SignatureInvalid(_))));
    }

    #[test]
    fn test_publish_rejects_too_long_lifetime() {
        let ops = fake_ops();
        let d = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        let too_long = RelayDescriptor { not_after: d.not_before + MAX_DESCRIPTOR_LIFETIME * 2.0, ..d.clone() };
        // Re-sign since not_after changed (signature covers everything).
        let resigned = RelayDescriptor { signature: (ops.sign)(&identity(1), &too_long.signing_payload()).to_vec(), ..too_long };
        let mut dir = make_dir(vec![], fake_ops());
        assert!(matches!(dir.publish(resigned), Err(DirectoryError::DescriptorLifetimeTooLong(_))));
    }

    #[test]
    fn test_publish_rotation_replaces_older_not_newer() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());
        let d1 = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        let d2 = make_descriptor(&ops, "10.0.0.2", 9001, &[ROLE_MIDDLE], NOW + 10.0, identity(1));
        let key = d1.identity_public;
        assert!(dir.publish(d1.clone()).unwrap());
        assert!(dir.publish(d2.clone()).unwrap());
        assert_eq!(dir.get(&key).unwrap().host, "10.0.0.2");
        // An older record than what's held must not clobber it.
        assert!(!dir.publish(d1).unwrap());
        assert_eq!(dir.get(&key).unwrap().host, "10.0.0.2");
    }

    #[test]
    fn test_sybil_rate_limit_blocks_new_identities_same_subnet() {
        let ops = fake_ops();
        let mut dir = Directory::new(DirectoryOptions {
            ops: fake_ops(),
            max_new_identities_per_subnet: Some(2),
            clock: Some(Box::new(|| TEST_CLOCK)),
            ..Default::default()
        })
        .unwrap();
        for i in 1..=2u8 {
            let d = make_descriptor(&ops, "10.0.0.1", 9000 + i as u16, &[ROLE_MIDDLE], NOW, identity(i));
            assert!(dir.publish(d).unwrap());
        }
        let d3 = make_descriptor(&ops, "10.0.0.1", 9003, &[ROLE_MIDDLE], NOW, identity(3));
        assert!(matches!(dir.publish(d3), Err(DirectoryError::SybilRateLimited(_))));
    }

    #[test]
    fn test_sybil_rate_limit_does_not_block_rotation() {
        let ops = fake_ops();
        let mut dir = Directory::new(DirectoryOptions {
            ops: fake_ops(),
            max_new_identities_per_subnet: Some(1),
            clock: Some(Box::new(|| TEST_CLOCK)),
            ..Default::default()
        })
        .unwrap();
        let d1 = make_descriptor(&ops, "10.0.0.1", 9001, &[ROLE_MIDDLE], NOW, identity(1));
        assert!(dir.publish(d1).unwrap());
        let d1b = make_descriptor(&ops, "10.0.0.1", 9002, &[ROLE_MIDDLE], NOW + 1.0, identity(1));
        assert!(dir.publish(d1b).unwrap());
    }

    #[test]
    fn test_sybil_rate_limit_classifies_by_verified_source_not_self_declared_host() {
        // Two "new identities" that each claim a
        // completely different self-declared host, but were actually both
        // published from the same real address block, must still count
        // against that block's limit -- otherwise the self-signed `host`
        // field alone lets one operator mint unlimited identities.
        let ops = fake_ops();
        let mut dir = Directory::new(DirectoryOptions {
            ops: fake_ops(),
            max_new_identities_per_subnet: Some(2),
            clock: Some(Box::new(|| TEST_CLOCK)),
            ..Default::default()
        })
        .unwrap();
        for i in 1..=2u8 {
            let host = format!("{i}.{i}.{i}.{i}");
            let d = make_descriptor(&ops, &host, 9000 + i as u16, &[ROLE_MIDDLE], NOW, identity(i));
            assert!(dir.publish_from(d, Some("10.0.0.1")).unwrap());
        }
        let d3 = make_descriptor(&ops, "99.99.99.99", 9003, &[ROLE_MIDDLE], NOW, identity(3));
        assert!(matches!(dir.publish_from(d3, Some("10.0.0.1")), Err(DirectoryError::SybilRateLimited(_))));
    }

    #[test]
    fn test_sybil_rate_limit_without_source_addr_falls_back_to_declared_host() {
        // `publish` (no known source, e.g. a purely local re-verification)
        // keeps classifying by `descriptor.host`, same as before this fix.
        let ops = fake_ops();
        let mut dir = Directory::new(DirectoryOptions {
            ops: fake_ops(),
            max_new_identities_per_subnet: Some(2),
            clock: Some(Box::new(|| TEST_CLOCK)),
            ..Default::default()
        })
        .unwrap();
        for i in 1..=2u8 {
            let d = make_descriptor(&ops, "10.0.0.1", 9000 + i as u16, &[ROLE_MIDDLE], NOW, identity(i));
            assert!(dir.publish(d).unwrap());
        }
        let d3 = make_descriptor(&ops, "10.0.0.1", 9003, &[ROLE_MIDDLE], NOW, identity(3));
        assert!(matches!(dir.publish(d3), Err(DirectoryError::SybilRateLimited(_))));
    }

    #[test]
    fn test_select_route_diversity_uses_verified_subnet_not_self_declared_host() {
        // `enforce_subnet_diversity` must also key off
        // the verified publish source, not `descriptor.host` -- otherwise
        // an operator can claim unrelated self-signed `host` fields for
        // relays that actually sit behind the same real address block and
        // still pass as "diverse" route hops.
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());

        let guard = make_descriptor(&ops, "9.9.9.9", 1, &[ROLE_GUARD], NOW, identity(1));
        let guard_id = guard.identity_public;
        dir.publish_from(guard, Some("10.0.0.1")).unwrap();

        // Same verified subnet as the guard, despite an unrelated
        // self-declared host.
        let exit_same_subnet = make_descriptor(&ops, "1.1.1.1", 2, &[ROLE_EXIT], NOW, identity(2));
        dir.publish_from(exit_same_subnet, Some("10.0.0.9")).unwrap();

        // A genuinely different verified subnet.
        let exit_diff = make_descriptor(&ops, "2.2.2.2", 3, &[ROLE_EXIT], NOW, identity(3));
        let exit_diff_id = exit_diff.identity_public;
        dir.publish_from(exit_diff, Some("20.0.0.5")).unwrap();

        let route = dir
            .select_route(SelectRouteOptions { hops: 2, preferred_guard: Some(guard_id), require_preferred_guard: true, ..Default::default() })
            .unwrap();
        assert_eq!(route.len(), 2);
        assert_eq!(route[0].identity_public, guard_id);
        assert_eq!(route[1].identity_public, exit_diff_id);
    }

    /// Security fix: the same anti-collusion property as the test above,
    /// but through `publish_verified` -- what `fetch_relay_directory`
    /// actually calls with a quorum-of-authorities-agreed subnet (see
    /// `consensus::compute_consensus`), since a client building its
    /// directory this way has no live connection to each relay to derive
    /// a `publish_from`-style source address from directly.
    #[test]
    fn test_select_route_diversity_uses_quorum_verified_subnet() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());

        let guard = make_descriptor(&ops, "9.9.9.9", 1, &[ROLE_GUARD], NOW, identity(1));
        let guard_id = guard.identity_public;
        dir.publish_verified(guard, Some(SubnetKey::V4([10, 0]))).unwrap();

        // Same quorum-verified subnet as the guard, despite an unrelated
        // self-declared host -- exactly the collusion this fix closes.
        let exit_same_subnet = make_descriptor(&ops, "1.1.1.1", 2, &[ROLE_EXIT], NOW, identity(2));
        dir.publish_verified(exit_same_subnet, Some(SubnetKey::V4([10, 0]))).unwrap();

        // A genuinely different quorum-verified subnet.
        let exit_diff = make_descriptor(&ops, "2.2.2.2", 3, &[ROLE_EXIT], NOW, identity(3));
        let exit_diff_id = exit_diff.identity_public;
        dir.publish_verified(exit_diff, Some(SubnetKey::V4([20, 0]))).unwrap();

        let route = dir
            .select_route(SelectRouteOptions { hops: 2, preferred_guard: Some(guard_id), require_preferred_guard: true, ..Default::default() })
            .unwrap();
        assert_eq!(route.len(), 2);
        assert_eq!(route[0].identity_public, guard_id);
        assert_eq!(route[1].identity_public, exit_diff_id, "the same-subnet colluding exit must be skipped in favor of the genuinely diverse one");
    }

    /// Without any quorum-verified subnet at all (e.g. `publish_verified`
    /// called with `None`, as for a descriptor that no vote supplied a
    /// subnet for), `subnet_of` must fall back to
    /// the self-declared host exactly as it always did -- this fix must
    /// not make diversity checking *more* permissive than before when
    /// there's genuinely no verified data to use.
    #[test]
    fn test_select_route_falls_back_to_self_declared_host_without_a_verified_subnet() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());

        let guard = make_descriptor(&ops, "9.9.9.9", 1, &[ROLE_GUARD], NOW, identity(1));
        let guard_id = guard.identity_public;
        dir.publish_verified(guard, None).unwrap();

        let exit_same_host_subnet = make_descriptor(&ops, "9.9.9.9", 2, &[ROLE_EXIT], NOW, identity(2));
        dir.publish_verified(exit_same_host_subnet, None).unwrap();

        let exit_diff = make_descriptor(&ops, "2.2.2.2", 3, &[ROLE_EXIT], NOW, identity(3));
        let exit_diff_id = exit_diff.identity_public;
        dir.publish_verified(exit_diff, None).unwrap();

        let route = dir
            .select_route(SelectRouteOptions { hops: 2, preferred_guard: Some(guard_id), require_preferred_guard: true, ..Default::default() })
            .unwrap();
        assert_eq!(route.len(), 2);
        assert_eq!(route[0].identity_public, guard_id);
        assert_eq!(route[1].identity_public, exit_diff_id, "same self-declared host as the guard must still be skipped when no verified subnet exists for either");
    }

    /// A clock a test can advance after construction, for simulating the
    /// passage of time between a publish and a later `select_route` call
    /// -- `Directory`'s own clock closure must be `Send`, so this uses
    /// `Arc<Mutex<f64>>` rather than the `Rc<RefCell<_>>` some other
    /// modules' tests use for the same purpose.
    fn movable_clock(start: f64) -> (Box<dyn Fn() -> f64 + Send>, Arc<Mutex<f64>>) {
        let now = Arc::new(Mutex::new(start));
        let reader = Arc::clone(&now);
        (Box::new(move || *reader.lock().unwrap()), now)
    }

    /// Security audit fix (2026-09-26, finding #5 -- no vetting before
    /// self-declaring "guard"): with `min_guard_age_seconds` set, a guard
    /// published moments ago must not be picked for an unpinned guard
    /// slot -- a brand-new identity cannot claim the guard role on day
    /// one just by setting the role byte in its own signed descriptor.
    #[test]
    fn test_select_route_guard_vetting_rejects_a_brand_new_guard() {
        let ops = fake_ops();
        let (clock, _now) = movable_clock(NOW);
        let mut dir = Directory::new(DirectoryOptions { ops: fake_ops(), clock: Some(clock), min_guard_age_seconds: Some(3600.0), ..Default::default() }).unwrap();
        dir.publish(make_descriptor(&ops, "9.9.9.9", 1, &[ROLE_GUARD], NOW, identity(1))).unwrap();
        dir.publish(make_descriptor(&ops, "9.9.9.10", 2, &[ROLE_EXIT], NOW, identity(2))).unwrap();

        let err = dir.select_route(SelectRouteOptions { hops: 2, seed: Some(1), ..Default::default() }).unwrap_err();
        assert!(matches!(err, DirectoryError::Generic(_)), "expected a vetting-specific error, got {err:?}");
    }

    /// Same setup, but the clock advances past `min_guard_age_seconds`
    /// before the route is built -- the guard is now eligible.
    #[test]
    fn test_select_route_guard_vetting_accepts_a_guard_once_old_enough() {
        let ops = fake_ops();
        let (clock, now) = movable_clock(NOW);
        let mut dir = Directory::new(DirectoryOptions { ops: fake_ops(), clock: Some(clock), min_guard_age_seconds: Some(3600.0), ..Default::default() }).unwrap();
        let guard = make_descriptor(&ops, "9.9.9.9", 1, &[ROLE_GUARD], NOW, identity(1));
        let guard_id = guard.identity_public;
        dir.publish(guard).unwrap();
        dir.publish(make_descriptor(&ops, "9.9.9.10", 2, &[ROLE_EXIT], NOW, identity(2))).unwrap();

        *now.lock().unwrap() += 3600.0;
        let route = dir.select_route(SelectRouteOptions { hops: 2, seed: Some(1), ..Default::default() }).unwrap();
        assert_eq!(route[0].identity_public, guard_id);
    }

    /// An explicit `preferred_guard` already carries its own trust basis
    /// (normally a previous session's own persisted choice) and must not
    /// be re-vetted from scratch -- otherwise every client restart would
    /// forget its already-established guard relationship and hard-fail
    /// route building until a fresh `min_guard_age_seconds` window elapses
    /// all over again.
    #[test]
    fn test_select_route_guard_vetting_exempts_an_explicit_preferred_guard() {
        let ops = fake_ops();
        let (clock, _now) = movable_clock(NOW);
        let mut dir = Directory::new(DirectoryOptions { ops: fake_ops(), clock: Some(clock), min_guard_age_seconds: Some(3600.0), ..Default::default() }).unwrap();
        let guard = make_descriptor(&ops, "9.9.9.9", 1, &[ROLE_GUARD], NOW, identity(1));
        let guard_id = guard.identity_public;
        dir.publish(guard).unwrap();
        dir.publish(make_descriptor(&ops, "9.9.9.10", 2, &[ROLE_EXIT], NOW, identity(2))).unwrap();

        let route = dir
            .select_route(SelectRouteOptions { hops: 2, seed: Some(1), preferred_guard: Some(guard_id), require_preferred_guard: true, ..Default::default() })
            .unwrap();
        assert_eq!(route[0].identity_public, guard_id);
    }

    /// `set_first_seen`/`first_seen_snapshot` round-trip: a caller that
    /// persists guard-observation history across `Directory` rebuilds
    /// (this object's own lifetime is normally one fetch cycle) can seed
    /// it back in, and a guard already old enough per the seeded history
    /// is immediately eligible even though this particular `Directory`
    /// instance just published it for the first time.
    #[test]
    fn test_first_seen_seeded_externally_makes_a_guard_immediately_eligible() {
        let ops = fake_ops();
        let (clock, _now) = movable_clock(NOW);
        let mut dir = Directory::new(DirectoryOptions { ops: fake_ops(), clock: Some(clock), min_guard_age_seconds: Some(3600.0), ..Default::default() }).unwrap();
        let guard = make_descriptor(&ops, "9.9.9.9", 1, &[ROLE_GUARD], NOW, identity(1));
        let guard_id = guard.identity_public;
        dir.set_first_seen(vec![(guard_id, NOW - 7200.0)]);
        dir.publish(guard).unwrap();
        dir.publish(make_descriptor(&ops, "9.9.9.10", 2, &[ROLE_EXIT], NOW, identity(2))).unwrap();

        let route = dir.select_route(SelectRouteOptions { hops: 2, seed: Some(1), ..Default::default() }).unwrap();
        assert_eq!(route[0].identity_public, guard_id);
        assert_eq!(dir.first_seen_snapshot().get(&guard_id), Some(&(NOW - 7200.0)), "publish must not overwrite an externally seeded, earlier first_seen");
    }

    #[test]
    fn test_select_route_picks_distinct_guard_middle_exit() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());
        dir.publish(make_descriptor(&ops, "10.0.1.1", 1, &[ROLE_GUARD], NOW, identity(1))).unwrap();
        dir.publish(make_descriptor(&ops, "10.0.2.1", 2, &[ROLE_MIDDLE], NOW, identity(2))).unwrap();
        dir.publish(make_descriptor(&ops, "10.0.3.1", 3, &[ROLE_EXIT], NOW, identity(3))).unwrap();
        let route = dir.select_route(SelectRouteOptions { hops: 3, seed: Some(42), ..Default::default() }).unwrap();
        assert_eq!(route.len(), 3);
        let ids: std::collections::HashSet<_> = route.iter().map(|d| d.identity_public).collect();
        assert_eq!(ids.len(), 3);
        assert!(route[0].roles.contains(&ROLE_GUARD.to_string()));
        assert!(route[2].roles.contains(&ROLE_EXIT.to_string()));
    }

    #[test]
    fn test_select_route_fails_with_insufficient_relays() {
        let dir = make_dir(vec![], fake_ops());
        assert!(dir.select_route(SelectRouteOptions { hops: 3, ..Default::default() }).is_err());
    }

    #[test]
    fn test_select_route_preferred_guard_used_when_live() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());
        dir.publish(make_descriptor(&ops, "10.0.1.1", 1, &[ROLE_GUARD], NOW, identity(1))).unwrap();
        dir.publish(make_descriptor(&ops, "10.0.1.2", 2, &[ROLE_GUARD], NOW, identity(2))).unwrap();
        dir.publish(make_descriptor(&ops, "10.0.3.1", 3, &[ROLE_EXIT], NOW, identity(3))).unwrap();
        let preferred = (ops.public_of)(&identity(2));
        let route = dir
            .select_route(SelectRouteOptions { hops: 2, seed: Some(1), preferred_guard: Some(preferred), ..Default::default() })
            .unwrap();
        assert_eq!(route[0].identity_public, preferred);
    }

    #[test]
    fn test_select_route_require_preferred_guard_raises_when_absent() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());
        dir.publish(make_descriptor(&ops, "10.0.1.1", 1, &[ROLE_GUARD], NOW, identity(1))).unwrap();
        dir.publish(make_descriptor(&ops, "10.0.3.1", 3, &[ROLE_EXIT], NOW, identity(3))).unwrap();
        let result = dir.select_route(SelectRouteOptions {
            hops: 2,
            preferred_guard: Some(identity(200)),
            require_preferred_guard: true,
            ..Default::default()
        });
        assert!(matches!(result, Err(DirectoryError::PreferredGuardUnavailable(_))));
    }

    #[test]
    fn test_select_route_excludes_identities() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());
        dir.publish(make_descriptor(&ops, "10.0.1.1", 1, &[ROLE_GUARD], NOW, identity(1))).unwrap();
        dir.publish(make_descriptor(&ops, "10.0.1.2", 2, &[ROLE_GUARD], NOW, identity(2))).unwrap();
        dir.publish(make_descriptor(&ops, "10.0.3.1", 3, &[ROLE_EXIT], NOW, identity(3))).unwrap();
        let excluded = (ops.public_of)(&identity(1));
        let route = dir
            .select_route(SelectRouteOptions { hops: 2, seed: Some(7), exclude_identities: vec![excluded], ..Default::default() })
            .unwrap();
        assert_ne!(route[0].identity_public, excluded);
    }

    #[test]
    fn test_select_route_exit_port_filters() {
        let ops = fake_ops();
        let mut dir = make_dir(vec![], fake_ops());
        dir.publish(make_descriptor(&ops, "10.0.1.1", 1, &[ROLE_GUARD], NOW, identity(1))).unwrap();
        let mut opts = CreateOptions::default();
        opts.exit_ports = Some(vec![443]);
        let exit_443 = RelayDescriptor::create(&ops, &identity(3), &identity(9), "10.0.3.1", 3, &[ROLE_EXIT], DEFAULT_DESCRIPTOR_LIFETIME, Some(NOW), opts).unwrap();
        dir.publish(exit_443).unwrap();
        let route = dir.select_route(SelectRouteOptions { hops: 2, seed: Some(3), exit_port: Some(443), ..Default::default() }).unwrap();
        assert_eq!(route[1].allows_exit_port(443), Some(true));

        let result = dir.select_route(SelectRouteOptions { hops: 2, seed: Some(3), exit_port: Some(9999), ..Default::default() });
        assert!(result.is_err());
    }

    #[test]
    fn test_prune_removes_expired() {
        let ops = fake_ops();
        // A shared, advanceable clock: publish while it reads NOW (inside
        // the descriptor's validity window), then move it forward past
        // `not_after` and confirm `prune()` drops the now-expired entry.
        let clock_value = Arc::new(Mutex::new(NOW));
        let clock_for_dir = clock_value.clone();
        let mut dir = Directory::new(DirectoryOptions {
            ops: fake_ops(),
            clock: Some(Box::new(move || *clock_for_dir.lock().unwrap())),
            ..Default::default()
        })
        .unwrap();
        let d = make_descriptor(&ops, "10.0.0.1", 1, &[ROLE_MIDDLE], NOW, identity(1));
        let key = d.identity_public;
        assert!(dir.publish(d).unwrap());
        assert!(dir.get(&key).is_some());
        *clock_value.lock().unwrap() = NOW + DEFAULT_DESCRIPTOR_LIFETIME + 100.0;
        assert!(dir.get(&key).is_none());
        assert_eq!(dir.prune(), 1);
        assert_eq!(dir.len(), 0);
    }

    #[test]
    fn test_ports_to_ranges_collapses_consecutive() {
        assert_eq!(ports_to_ranges(&[80, 81, 82, 443]), vec![(80, 82), (443, 443)]);
    }

    #[test]
    fn test_subnet_key_groups_v4_by_16() {
        assert_eq!(subnet_key("10.0.1.1"), subnet_key("10.0.2.2"));
        assert_ne!(subnet_key("10.0.1.1"), subnet_key("10.1.1.1"));
        assert_eq!(subnet_key("not-an-ip"), None);
    }

    // -- fetch_relay_directory / dir_round_trip: pure-logic edges only --
    // the actual network round trip needs a live authority and is not
    // exercised here; see this module's own docs on `dir_round_trip` for
    // what remains "written but unverified pending a live network".

    #[test]
    fn test_fetch_relay_directory_rejects_empty_address_list() {
        // Pure logic, no network: `fetch_relay_directory` checks this
        // before ever opening a socket. A real network round trip (a live
        // authority actually answering) is not exercised by this test
        // suite -- see this module's own docs on `dir_round_trip` for what
        // remains "written but unverified pending a live network" (a real
        // per-address round trip can take up to
        // ~20s on failure per `DIR_ROUND_TRIP_TIMEOUT`'s own docs, far too
        // slow for this crate's otherwise-instant unit test suite).
        let err = fetch_relay_directory(&[], None).unwrap_err();
        assert!(matches!(err, DirectoryError::Generic(_)));
    }

    /// `fetch_relay_directory`'s vote-verification closure re-orders
    /// `Ed25519Ops::verify`'s `(public, message, signature)` argument shape
    /// into `consensus::decode_vote`'s `(authority, signature, message)`
    /// shape -- the single highest-risk line in that fix, since getting it
    /// wrong would silently break every vote's verification (either
    /// rejecting every legitimate vote, so that no fetch succeeds, or -- if some other mistake happened to compile --
    /// accepting a forged one). Exercises the exact closure shape used
    /// there against real `ed25519-dalek` signing/verification (no
    /// network needed: `encode_vote`/`decode_vote` are pure wire framing).
    #[test]
    fn test_vote_verify_closure_matches_ed25519ops_argument_order() {
        let ops = Ed25519Ops::real();
        let private = [7u8; KEY_LEN];
        let public = (ops.public_of)(&private);
        let now = 1_000_000.0;
        let encoded = crate::consensus::encode_vote(public, &[], now, crate::consensus::DEFAULT_VOTE_LIFETIME, |msg| {
            (ops.sign)(&private, msg)
        })
        .unwrap();

        // A real, correctly-signed vote from a pinned key verifies.
        let vote = decode_vote(&encoded, Trusted::Keys(&[public]), now, |pk, sig, msg| (ops.verify)(pk, msg, sig)).unwrap();
        assert_eq!(vote.authority, public);
        assert!(vote.entries.is_empty());

        // The same vote from an *unpinned* key is rejected (pinning is
        // actually enforced, not accidentally bypassed).
        let other = [9u8; KEY_LEN];
        assert!(decode_vote(&encoded, Trusted::Keys(&[other]), now, |pk, sig, msg| (ops.verify)(pk, msg, sig)).is_err());

        // A tampered signature is rejected (the closure isn't accidentally
        // wired to something that always returns true).
        let mut tampered = encoded.clone();
        *tampered.last_mut().unwrap() ^= 0xFF;
        assert!(decode_vote(&tampered, Trusted::Keys(&[public]), now, |pk, sig, msg| (ops.verify)(pk, msg, sig)).is_err());
    }

    /// This crate's own `AuthorityService` answers FETCH but not VOTE, which
    /// makes it the authority a lost or withheld vote looks like. A lone
    /// authority is held to a quorum of one, so the fetch must fail rather
    /// than take the unsigned list it would happily serve.
    #[test]
    fn test_a_lone_authority_that_sends_no_vote_is_not_asked_for_an_unsigned_list() {
        use crate::relay::RelayNodeOptions;

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("failed to start tokio runtime");
        let local = tokio::task::LocalSet::new();

        let outcome: Result<usize, String> = local.block_on(&rt, async move {
            let directory = Rc::new(RefCell::new(Directory::new(DirectoryOptions::default()).map_err(|e| e.to_string())?));
            let node = Rc::new(RefCell::new(RelayNode::new(RelayNodeOptions::default()).map_err(|e| e.to_string())?));
            let authority_addr = RelayNode::start(&node, ("127.0.0.1".to_string(), 0)).await.map_err(|e| e.to_string())?;
            AuthorityService::install(&node, directory);
            tokio::task::spawn_local(RelayNode::serve_loop(node.clone()));

            tokio::task::spawn_blocking(move || {
                fetch_relay_directory(&[authority_addr], None).map(|d| d.all().len()).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        });

        let error = outcome.expect_err("no vote, so no directory");
        assert!(error.contains("no directory consensus"), "{error}");
    }

    /// Security audit fix (2026-09-26, finding MH2 -- NAT-rendezvous
    /// protocol is entirely plaintext): proves `register_over_circuit`
    /// (relay side) and `AuthorityService::install_full`'s NAT dispatch
    /// (introducer side) actually complete a real REGISTER/REGISTERED/
    /// REGISTER_CONFIRM exchange over a real one-hop onion circuit, over
    /// real loopback UDP -- this crate has no CLI-level test harness for
    /// `AuthorityService` (unlike the Authority crate's own dedicated
    /// `allium-authority-cli` test), so this lives here instead, mirroring
    /// `relay.rs`'s own `test_two_hop_extend_over_real_loopback_udp_sockets`
    /// for the tokio/`LocalSet` real-network test pattern.
    #[test]
    fn test_register_over_circuit_reaches_a_real_introducer_and_completes_registration() {
        use crate::nat::{Ed25519Ops as NatEd25519Ops, NatAgent, NatRendezvous};
        use crate::relay::RelayNodeOptions;

        fn now_secs() -> f64 {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
        }

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("failed to start tokio runtime");
        let local = tokio::task::LocalSet::new();

        let outcome: Result<bool, String> = local.block_on(&rt, async move {
            let directory = Rc::new(RefCell::new(Directory::new(DirectoryOptions::default()).map_err(|e| e.to_string())?));

            let introducer_identity_private = [0x55u8; 32];
            let introducer_identity_public = (NatEd25519Ops::real().public_of)(&introducer_identity_private);
            let introducer_x25519_private = (NatEd25519Ops::real().x25519_generate)();
            let introducer_x25519_public = (NatEd25519Ops::real().x25519_public)(&introducer_x25519_private);
            let nat_rendezvous = Rc::new(RefCell::new(NatRendezvous::new(
                introducer_identity_private,
                introducer_x25519_private,
                Box::new(|_identity: &[u8]| None),
                Box::new(now_secs),
                100.0,
                100,
                NatEd25519Ops::real(),
            )));

            let node = Rc::new(RefCell::new(RelayNode::new(RelayNodeOptions::default()).map_err(|e| e.to_string())?));
            let authority_addr = RelayNode::start(&node, ("127.0.0.1".to_string(), 0)).await.map_err(|e| e.to_string())?;
            AuthorityService::install_full(&node, directory, None, Some(nat_rendezvous.clone()));
            tokio::task::spawn_local(RelayNode::serve_loop(node.clone()));

            let relay_identity_private = [0x66u8; 32];
            let relay_identity_public = (NatEd25519Ops::real().public_of)(&relay_identity_private);
            let relay_x25519_private = (NatEd25519Ops::real().x25519_generate)();
            let agent = NatAgent::new(
                relay_identity_private,
                relay_x25519_private,
                authority_addr,
                vec![introducer_identity_public],
                vec![introducer_x25519_public],
                Box::new(now_secs),
                100.0,
                100,
                NatEd25519Ops::real(),
            )
            .map_err(|e| e.to_string())?;

            // `register_over_circuit`'s own blocking `CircuitBuilder` call
            // must run on a dedicated OS thread -- this `LocalSet` needs to
            // keep polling to drive `RelayNode::serve_loop` concurrently
            // while the round trip is in flight. `NatAgent` moves into the
            // thread wholesale (its closures are `Send` -- see `nat.rs`'s
            // `SignFn`/`VerifyFn`/`PublicOfFn`/`clock` doc comments).
            let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();
            std::thread::spawn(move || {
                let mut agent = agent;
                let outcome = register_over_circuit(&mut agent, None).map_err(|e| e.to_string());
                let _ = tx.send(outcome);
            });
            loop {
                match rx.try_recv() {
                    Ok(outcome) => {
                        outcome?;
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return Err("register_over_circuit thread exited without a result".to_string());
                    }
                }
            }

            // `REGISTER_CONFIRM` gets no reply (see `on_register_confirm`'s
            // doc), so `register_over_circuit` returning `Ok` only means
            // the bytes were sent -- the authority's own `deliver` handler
            // that actually applies it runs as a separately-scheduled
            // `spawn_local` task on this same executor, so it may not have
            // run yet the instant this returns. Poll briefly rather than
            // checking exactly once.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                if nat_rendezvous.borrow_mut().registered_addr(&relay_identity_public).is_some() {
                    return Ok(true);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(false);
                }
                tokio::task::yield_now().await;
            }
        });

        let registered = outcome.expect(
            "a real REGISTER/REGISTERED/REGISTER_CONFIRM exchange over a real one-hop onion circuit to a real introducer should complete",
        );
        assert!(registered, "the relay identity must actually be registered on the introducer's NatRendezvous after a successful exchange");
    }
}
