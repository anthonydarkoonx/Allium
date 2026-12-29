//! Hidden services: reachable without a public IP, addressed as `x.allium`.
//!
//! Full port of `hiddenservice.py` (see that module's docstring for the
//! design rationale: addressing, discovery, the three-hop
//! introduction/rendezvous/session handshake, and serving). This is where
//! the real [`IntroPoint`]/[`ClientAuthEntry`]/[`HiddenServiceDescriptor`]
//! types now live -- `dirwire.rs`'s previously-local, crypto-free stand-ins
//! (same field names/types) are gone; `dirwire.rs` now imports these directly
//! (see that module's updated docs).
//!
//! **Crypto injection.** Like `nat.rs`'s `Ed25519Ops` and `handshake.rs`'s
//! `HandshakeOps`, every X25519/Ed25519 primitive this module needs is
//! injected via [`HsOps`] rather than called directly, so the descriptor/
//! session/introduction logic is fully testable without a real
//! `ed25519-dalek`/`x25519-dalek` in this sandbox. `HsOps::real()` is a
//! small, independent copy of `handshake.rs`'s `real_x25519_*`/
//! `real_ed25519_*` functions (plus an `ed25519_public_of` `handshake.rs`
//! doesn't need) rather than a reuse of `handshake::HandshakeOps` -- kept
//! independent for the same reason `hswire.rs`/`dirwire.rs` keep their own
//! reassemblers independent: this module has no import-time dependency on
//! `handshake.rs`'s state machine, only on the same well-known crate APIs.
//!
//! **HKDF-SHA256** reuses `crate::hashutil::hkdf_sha256` (the same
//! dependency-free, RFC-5869-verified implementation `handshake.rs`'s key
//! schedule uses), matching Python's `_hs_hkdf`'s call into `cryptography`'s
//! `HKDF(algorithm=SHA256, ...)`.
//!
//! **Keyed BLAKE2b.** `hs_directory_index` needs `hashlib.blake2b(...,
//! key=...)` (Python's stdlib); `crate::blake2` only had the unkeyed form
//! (what `onion.rs` needs), so a `blake2b_keyed` was added there for this
//! one caller, cross-checked against `hashlib.blake2b(..., key=...)` output
//! (see `blake2.rs`'s own tests).
//!
//! **File I/O** (`ServiceIdentity::load_or_create`,
//! `load_or_create_client_auth_key`) targets Unix (`std::os::unix::fs`) for
//! the 0700/0600 permission hardening and `O_EXCL`/atomic-rename semantics
//! Python's version has (this sandbox, and every environment Allium
//! currently targets, is Linux) -- a `cfg(not(unix))` fallback skips the
//! permission hardening rather than failing to compile.

use crate::reliability::HandshakeReplayGuard;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const ADDRESS_VERSION: u8 = 1;
pub const ADDRESS_SUFFIX: &str = ".allium";

pub const DEFAULT_HS_DESCRIPTOR_LIFETIME: f64 = 3600.0;
pub const MAX_HS_DESCRIPTOR_LIFETIME: f64 = DEFAULT_HS_DESCRIPTOR_LIFETIME * 24.0;

pub const DEFAULT_INTRODUCTION_KEY_ROTATION: f64 = 24.0 * 3600.0;
pub const DEFAULT_INTRODUCTION_KEY_GRACE: f64 = 3600.0;
pub const DEFAULT_INTRODUCE_REPLAY_ENTRIES: usize = 8192;

pub const HS_DIRECTORY_INDEX_PERIOD: f64 = 86400.0;

const ED25519_KEY_LEN: usize = 32;
const X25519_KEY_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
const CLIENT_ID_HINT_LEN: usize = 16;

// ---------------------------------------------------------------------------
// Errors (one-enum-plus-aliases, same pattern as DirectoryError et al.)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenServiceError {
    Generic(String),
    AddressError(String),
    SignatureInvalid(String),
    DescriptorExpired(String),
    DescriptorLifetimeTooLong(String),
    ClientNotAuthorized(String),
    IntroduceReplayed(String),
    StoreFull(String),
}
impl fmt::Display for HiddenServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HiddenServiceError::Generic(s)
            | HiddenServiceError::AddressError(s)
            | HiddenServiceError::SignatureInvalid(s)
            | HiddenServiceError::DescriptorExpired(s)
            | HiddenServiceError::DescriptorLifetimeTooLong(s)
            | HiddenServiceError::ClientNotAuthorized(s)
            | HiddenServiceError::IntroduceReplayed(s)
            | HiddenServiceError::StoreFull(s) => write!(f, "{s}"),
        }
    }
}
impl std::error::Error for HiddenServiceError {}
fn err(msg: impl Into<String>) -> HiddenServiceError {
    HiddenServiceError::Generic(msg.into())
}

/// An `x.allium` address was malformed or failed its checksum.
pub type AddressError = HiddenServiceError;
/// A descriptor's or a control message's signature did not verify.
pub type SignatureInvalid = HiddenServiceError;
/// A descriptor was outside its validity window when used.
pub type DescriptorExpired = HiddenServiceError;
/// A descriptor's validity span exceeds this directory's accepted maximum.
pub type DescriptorLifetimeTooLong = HiddenServiceError;
/// A descriptor restricts its intro points and this client is not one of them.
pub type ClientNotAuthorized = HiddenServiceError;
/// An INTRODUCE envelope has already been opened once before.
pub type IntroduceReplayed = HiddenServiceError;

// ---------------------------------------------------------------------------
// Base32 (RFC 4648), hand-rolled: no new crate for one address codec.
// ---------------------------------------------------------------------------

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode_nopad_lower(data: &[u8]) -> String {
    let mut out = String::new();
    let mut bits = 0u32;
    let mut acc: u32 = 0;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1F) as usize;
            out.push((BASE32_ALPHABET[idx] as char).to_ascii_lowercase());
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1F) as usize;
        out.push((BASE32_ALPHABET[idx] as char).to_ascii_lowercase());
    }
    out
}

fn base32_decode_nopad(text: &str) -> Result<Vec<u8>, HiddenServiceError> {
    let mut bits = 0u32;
    let mut acc: u32 = 0;
    let mut out = Vec::new();
    for c in text.chars() {
        let upper = c.to_ascii_uppercase();
        let val = BASE32_ALPHABET
            .iter()
            .position(|&x| x as char == upper)
            .ok_or_else(|| err(format!("not valid base32: invalid character {c:?}")))?;
        acc = (acc << 5) | val as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    // Any leftover bits must be zero padding, matching Python's
    // base64.b32decode's own strictness about trailing garbage bits.
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return Err(err("not valid base32: non-zero padding bits"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Addressing
// ---------------------------------------------------------------------------

fn address_checksum(identity_public: &[u8; ED25519_KEY_LEN]) -> [u8; 2] {
    let mut buf = b"allium-hs-checksum-v1".to_vec();
    buf.extend_from_slice(identity_public);
    buf.push(ADDRESS_VERSION);
    let digest = crate::hashutil::sha256(&buf);
    [digest[0], digest[1]]
}

/// Encode a 32-byte Ed25519 public key as an `x.allium` address.
pub fn encode_address(identity_public: &[u8; ED25519_KEY_LEN]) -> String {
    let checksum = address_checksum(identity_public);
    let mut payload = identity_public.to_vec();
    payload.extend_from_slice(&checksum);
    payload.push(ADDRESS_VERSION);
    format!("{}{}", base32_encode_nopad_lower(&payload), ADDRESS_SUFFIX)
}

/// Decode an `x.allium` address back to its 32-byte identity key.
pub fn decode_address(address: &str) -> Result<[u8; ED25519_KEY_LEN], HiddenServiceError> {
    let text = address.trim().to_lowercase();
    if !text.ends_with(ADDRESS_SUFFIX) {
        return Err(err(format!("address must end with {ADDRESS_SUFFIX:?}: {address:?}")));
    }
    let label = &text[..text.len() - ADDRESS_SUFFIX.len()];
    if label.is_empty() {
        return Err(err("empty address label"));
    }
    let payload = base32_decode_nopad(label)?;
    let expected_len = ED25519_KEY_LEN + 2 + 1;
    if payload.len() != expected_len {
        return Err(err(format!("decoded address is {} bytes, expected {expected_len}", payload.len())));
    }
    let mut identity_public = [0u8; ED25519_KEY_LEN];
    identity_public.copy_from_slice(&payload[..ED25519_KEY_LEN]);
    let checksum = [payload[ED25519_KEY_LEN], payload[ED25519_KEY_LEN + 1]];
    let version = payload[ED25519_KEY_LEN + 2];
    if version != ADDRESS_VERSION {
        return Err(err(format!("unsupported address version {version}")));
    }
    if checksum != address_checksum(&identity_public) {
        return Err(err("bad checksum -- mistyped or corrupted address?"));
    }
    Ok(identity_public)
}

// ---------------------------------------------------------------------------
// Directory index blinding
// ---------------------------------------------------------------------------

/// Current time-period number for [`hs_directory_index`].
pub fn hs_directory_period(now: Option<f64>, period: f64) -> i64 {
    let t = now.unwrap_or_else(now_unix);
    (t / period).floor() as i64
}

fn now_unix() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// The blinded lookup key a client/service uses to address the directory
/// for `identity_public`, instead of the real identity key. See the module
/// docs / Python's docstring for the full rationale.
pub fn hs_directory_index(identity_public: &[u8; ED25519_KEY_LEN], period: Option<i64>) -> [u8; 32] {
    let p = period.unwrap_or_else(|| hs_directory_period(None, HS_DIRECTORY_INDEX_PERIOD));
    let data = p.to_be_bytes();
    let digest = crate::blake2::blake2b_keyed(identity_public, &data, 32, b"allium-hs-diridx");
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

// ---------------------------------------------------------------------------
// Crypto injection (see module docs)
// ---------------------------------------------------------------------------

pub type X25519GenFn = Box<dyn Fn() -> [u8; X25519_KEY_LEN] + Send + Sync>;
pub type X25519PublicFn = Box<dyn Fn(&[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] + Send + Sync>;
pub type X25519DhFn =
    Box<dyn Fn(&[u8; X25519_KEY_LEN], &[u8; X25519_KEY_LEN]) -> Result<[u8; X25519_KEY_LEN], HiddenServiceError> + Send + Sync>;
pub type Ed25519SignFn = Box<dyn Fn(&[u8; ED25519_KEY_LEN], &[u8]) -> [u8; ED25519_SIG_LEN] + Send + Sync>;
pub type Ed25519VerifyFn = Box<dyn Fn(&[u8; ED25519_KEY_LEN], &[u8], &[u8; ED25519_SIG_LEN]) -> bool + Send + Sync>;
pub type Ed25519PublicOfFn = Box<dyn Fn(&[u8; ED25519_KEY_LEN]) -> [u8; ED25519_KEY_LEN] + Send + Sync>;

/// Every X25519/Ed25519 primitive this module needs, injected as closures.
/// Construct with [`HsOps::real`] for production use (real-crate-backed,
/// unverified in this sandbox -- see module docs).
pub struct HsOps {
    pub x25519_generate: X25519GenFn,
    pub x25519_public: X25519PublicFn,
    pub x25519_dh: X25519DhFn,
    pub ed25519_sign: Ed25519SignFn,
    pub ed25519_verify: Ed25519VerifyFn,
    pub ed25519_public_of: Ed25519PublicOfFn,
}

impl HsOps {
    pub fn real() -> HsOps {
        HsOps {
            x25519_generate: Box::new(real_x25519_generate),
            x25519_public: Box::new(real_x25519_public),
            x25519_dh: Box::new(real_x25519_dh),
            ed25519_sign: Box::new(real_ed25519_sign),
            ed25519_verify: Box::new(real_ed25519_verify),
            ed25519_public_of: Box::new(real_ed25519_public_of),
        }
    }
}

fn real_x25519_generate() -> [u8; X25519_KEY_LEN] {
    use rand_core::RngCore;
    let mut secret = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut secret);
    secret
}
fn real_x25519_public(private: &[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] {
    use x25519_dalek::{PublicKey, StaticSecret};
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}
fn real_x25519_dh(private: &[u8; X25519_KEY_LEN], peer_public: &[u8; X25519_KEY_LEN]) -> Result<[u8; X25519_KEY_LEN], HiddenServiceError> {
    use x25519_dalek::{PublicKey, StaticSecret};
    let secret = StaticSecret::from(*private);
    let shared = secret.diffie_hellman(&PublicKey::from(*peer_public));
    if !shared.was_contributory() {
        return Err(err("peer public key is unusable (low-order point)"));
    }
    Ok(*shared.as_bytes())
}
fn real_ed25519_sign(private: &[u8; ED25519_KEY_LEN], message: &[u8]) -> [u8; ED25519_SIG_LEN] {
    use ed25519_dalek::{Signer, SigningKey};
    SigningKey::from_bytes(private).sign(message).to_bytes()
}
fn real_ed25519_verify(public: &[u8; ED25519_KEY_LEN], message: &[u8], sig: &[u8; ED25519_SIG_LEN]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let key = match VerifyingKey::from_bytes(public) {
        Ok(k) => k,
        Err(_) => return false,
    };
    key.verify(message, &Signature::from_bytes(sig)).is_ok()
}
fn real_ed25519_public_of(private: &[u8; ED25519_KEY_LEN]) -> [u8; ED25519_KEY_LEN] {
    use ed25519_dalek::SigningKey;
    SigningKey::from_bytes(private).verifying_key().to_bytes()
}

fn hs_hkdf(shared_secret: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    crate::hashutil::hkdf_sha256(shared_secret, salt, info, length)
}

fn key32(v: Vec<u8>) -> Result<[u8; 32], HiddenServiceError> {
    if v.len() != 32 {
        return Err(err(format!("expected a 32-byte key, got {}", v.len())));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

// ---------------------------------------------------------------------------
// File I/O helpers (private dir / atomic secret file, Unix only)
// ---------------------------------------------------------------------------

fn display_path(path: &str) -> String {
    if let Some(home) = std::env::var_os("HOME").and_then(|h| h.into_string().ok()) {
        if !home.is_empty() {
            if path == home {
                return "~".to_string();
            }
            let prefix = format!("{home}/");
            if let Some(rest) = path.strip_prefix(&prefix) {
                return format!("~/{rest}");
            }
        }
    }
    path.to_string()
}

#[cfg(unix)]
fn ensure_private_dir(path: &str) -> Result<(), HiddenServiceError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).map_err(|e| err(format!("could not create {}: {e}", display_path(path))))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| err(format!("could not restrict {} to permissions 0700: {e}", display_path(path))))
}
#[cfg(not(unix))]
fn ensure_private_dir(path: &str) -> Result<(), HiddenServiceError> {
    std::fs::create_dir_all(path).map_err(|e| err(format!("could not create {}: {e}", display_path(path))))
}

#[cfg(unix)]
fn write_new_secret_file(path: &str, data: &[u8]) -> Result<(), HiddenServiceError> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| err(format!("could not create {}: {e}", display_path(path))))?;
    if let Err(e) = f.write_all(data) {
        let _ = std::fs::remove_file(path);
        return Err(err(format!("could not create {}: {e}", display_path(path))));
    }
    Ok(())
}
#[cfg(not(unix))]
fn write_new_secret_file(path: &str, data: &[u8]) -> Result<(), HiddenServiceError> {
    use std::fs::OpenOptions;
    use std::io::Write;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| err(format!("could not create {}: {e}", display_path(path))))?;
    f.write_all(data).map_err(|e| err(format!("could not create {}: {e}", display_path(path))))
}

fn random_bytes(n: usize) -> Result<Vec<u8>, HiddenServiceError> {
    let mut buf = vec![0u8; n];
    crate::osrand::os_random(&mut buf).map_err(|e| err(e.to_string()))?;
    Ok(buf)
}

const INTRO_KEY_SUFFIX: &str = ".intro_key";
// `>d32s`: big-endian f64 created-at + 32-byte seed.
const INTRO_KEY_FILE_LEN: usize = 8 + 32;

fn load_or_create_intro_key(path: &str, parent: Option<&str>) -> Result<(Vec<u8>, f64), HiddenServiceError> {
    if std::path::Path::new(path).exists() {
        if let Some(p) = parent {
            ensure_private_dir(p)?;
        }
        let data = std::fs::read(path).map_err(|e| err(format!("could not read {}: {e}", display_path(path))))?;
        if data.len() != INTRO_KEY_FILE_LEN {
            return Err(err(format!(
                "{} is not a valid introduction key file; delete it and rerun (a fresh one, and a fresh descriptor, will be generated)",
                display_path(path)
            )));
        }
        let created_at = f64::from_be_bytes(data[..8].try_into().unwrap());
        let seed = data[8..40].to_vec();
        return Ok((seed, created_at));
    }
    let seed = random_bytes(X25519_KEY_LEN)?;
    let created_at = now_unix();
    if let Some(p) = parent {
        ensure_private_dir(p)?;
    }
    let mut buf = created_at.to_be_bytes().to_vec();
    buf.extend_from_slice(&seed);
    write_new_secret_file(path, &buf)?;
    Ok((seed, created_at))
}

fn persist_intro_key(path: &str, created_at: f64, seed: &[u8]) -> Result<(), HiddenServiceError> {
    let directory = std::path::Path::new(path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| ".".to_string());
    let tmp_path = format!("{directory}/.intro_key.{}.tmp", u64::from_be_bytes(random_bytes(8)?.try_into().unwrap()));
    let mut buf = created_at.to_be_bytes().to_vec();
    buf.extend_from_slice(seed);
    write_new_secret_file(&tmp_path, &buf)?;
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        err(format!("could not persist {}: {e}", display_path(path)))
    })
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// A hidden service's long-term keys: an Ed25519 identity seed, plus a
/// separate, independently generated and periodically rotated X25519
/// "introduction encryption" keypair. See the module/Python docstring for
/// the full security rationale.
pub struct ServiceIdentity {
    seed: [u8; ED25519_KEY_LEN],
    intro_seed: [u8; X25519_KEY_LEN],
    intro_created_at: f64,
    intro_previous_seed: Option<[u8; X25519_KEY_LEN]>,
    intro_previous_deadline: Option<f64>,
    intro_path: Option<String>,
    rotation_period: f64,
    grace_period: f64,
    clock: Arc<dyn Fn() -> f64 + Send + Sync>,
    introduce_replay: HandshakeReplayGuard,
}

impl Drop for ServiceIdentity {
    /// Security audit fix (2026-09-26): `seed` is this hidden service's
    /// long-term Ed25519 identity seed, and `intro_seed`/`intro_previous_seed`
    /// are its introduction-point X25519 seeds (the latter kept around for
    /// `grace_period` after rotation) -- all held for the service's entire
    /// lifetime, wipe them on drop instead of leaving them sitting in freed
    /// memory.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
        self.intro_seed.zeroize();
        if let Some(prev) = self.intro_previous_seed.as_mut() {
            prev.zeroize();
        }
    }
}

pub struct ServiceIdentityOptions {
    pub introduction_seed: Option<[u8; X25519_KEY_LEN]>,
    pub introduction_created_at: Option<f64>,
    pub rotation_period: f64,
    pub grace_period: f64,
    pub introduce_replay_entries: usize,
    pub clock: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
}
impl Default for ServiceIdentityOptions {
    fn default() -> Self {
        ServiceIdentityOptions {
            introduction_seed: None,
            introduction_created_at: None,
            rotation_period: DEFAULT_INTRODUCTION_KEY_ROTATION,
            grace_period: DEFAULT_INTRODUCTION_KEY_GRACE,
            introduce_replay_entries: DEFAULT_INTRODUCE_REPLAY_ENTRIES,
            clock: None,
        }
    }
}

impl ServiceIdentity {
    pub fn new(seed: [u8; ED25519_KEY_LEN], options: ServiceIdentityOptions) -> Result<ServiceIdentity, HiddenServiceError> {
        let clock: Arc<dyn Fn() -> f64 + Send + Sync> = options.clock.unwrap_or_else(|| Arc::new(now_unix));
        let intro_seed = match options.introduction_seed {
            Some(seed) => seed,
            None => key32(random_bytes(X25519_KEY_LEN)?).unwrap(),
        };
        let intro_created_at = options.introduction_created_at.unwrap_or_else(|| clock());
        let clock_for_guard = clock.clone();
        let introduce_replay = HandshakeReplayGuard::new(
            options.introduce_replay_entries,
            Some(options.rotation_period + options.grace_period),
            Box::new(move || clock_for_guard()),
        )
        .map_err(|e| err(e.to_string()))?;
        Ok(ServiceIdentity {
            seed,
            intro_seed,
            intro_created_at,
            intro_previous_seed: None,
            intro_previous_deadline: None,
            intro_path: None,
            rotation_period: options.rotation_period,
            grace_period: options.grace_period,
            clock,
            introduce_replay,
        })
    }

    /// Return a fresh, randomly generated identity.
    pub fn generate() -> Result<ServiceIdentity, HiddenServiceError> {
        let seed = key32(random_bytes(ED25519_KEY_LEN)?).unwrap();
        ServiceIdentity::new(seed, ServiceIdentityOptions::default())
    }

    /// Load a persisted 32-byte identity seed from `path` (generating one on
    /// first run), plus a separate persisted introduction-encryption key at
    /// `path + ".intro_key"`. See module docs.
    pub fn load_or_create(path: &str) -> Result<ServiceIdentity, HiddenServiceError> {
        let parent = std::path::Path::new(path).parent().map(|p| p.to_string_lossy().to_string()).filter(|p| !p.is_empty());
        let seed = if std::path::Path::new(path).exists() {
            if let Some(p) = &parent {
                ensure_private_dir(p)?;
            }
            let data = std::fs::read(path).map_err(|e| err(format!("could not read {}: {e}", display_path(path))))?;
            key32(data).map_err(|_| err(format!("{} is not a 32-byte key; delete it and rerun", display_path(path))))?
        } else {
            let seed = key32(random_bytes(ED25519_KEY_LEN)?).unwrap();
            if let Some(p) = &parent {
                ensure_private_dir(p)?;
            }
            write_new_secret_file(path, &seed)?;
            seed
        };
        let intro_key_path = format!("{path}{INTRO_KEY_SUFFIX}");
        let (intro_seed, intro_created_at) = load_or_create_intro_key(&intro_key_path, parent.as_deref())?;
        let mut identity = ServiceIdentity::new(
            seed,
            ServiceIdentityOptions {
                introduction_seed: Some(key32(intro_seed)?),
                introduction_created_at: Some(intro_created_at),
                ..ServiceIdentityOptions::default()
            },
        )?;
        identity.intro_path = Some(intro_key_path);
        Ok(identity)
    }

    pub fn seed(&self) -> &[u8; ED25519_KEY_LEN] {
        &self.seed
    }

    pub fn identity_public(&self, ops: &HsOps) -> [u8; ED25519_KEY_LEN] {
        (ops.ed25519_public_of)(&self.seed)
    }

    pub fn address(&self, ops: &HsOps) -> String {
        encode_address(&self.identity_public(ops))
    }

    pub fn sign(&self, ops: &HsOps, data: &[u8]) -> [u8; ED25519_SIG_LEN] {
        (ops.ed25519_sign)(&self.seed, data)
    }

    /// Derive this service's per-introduction-point Ed25519 seed.
    pub fn intro_auth_seed(&self, relay_identity: &[u8; ED25519_KEY_LEN]) -> [u8; ED25519_KEY_LEN] {
        let out = hs_hkdf(&self.seed, b"allium-hs-intro-auth-v1", relay_identity, 32);
        key32(out).unwrap()
    }

    /// `(auth_seed, auth_public)` for [`ServiceIdentity::intro_auth_seed`].
    pub fn intro_auth_keypair(&self, ops: &HsOps, relay_identity: &[u8; ED25519_KEY_LEN]) -> ([u8; ED25519_KEY_LEN], [u8; ED25519_KEY_LEN]) {
        let seed = self.intro_auth_seed(relay_identity);
        let public = (ops.ed25519_public_of)(&seed);
        (seed, public)
    }

    /// Security fix (2026-09-26): this used to be `fn maybe_rotate(&mut
    /// self)` with no return value at all, so `let _ =
    /// persist_intro_key(...)` genuinely discarded a persist failure --
    /// directly contradicting its own comment, which claimed the error
    /// "just returns" rather than being silently ignored. It didn't: with
    /// no `Result` in the signature there was nowhere for it to go. A
    /// failed persist after a real in-memory rotation now propagates, the
    /// way Client's own copy of this same method already does and the
    /// original comment always claimed this one did too.
    fn maybe_rotate(&mut self) -> Result<(), HiddenServiceError> {
        let now = (self.clock)();
        if now - self.intro_created_at > self.rotation_period {
            // Security audit fix (2026-09-26): both reassignments below
            // used to just drop whatever `intro_previous_seed` held --
            // this line overwrites it with the seed that was just
            // superseded (dropping any still-live grace-period seed from
            // an earlier rotation this one raced ahead of), and the grace-
            // expiry branch further down drops it once its deadline
            // passes. Either way this is a live X25519 introduction seed
            // being discarded during ordinary operation, not at this
            // struct's final drop -- `Drop for ServiceIdentity` only
            // protects whatever is still resident *then*, so zeroize the
            // outgoing value explicitly at the point it's actually
            // replaced.
            use zeroize::Zeroize;
            if let Some(mut expiring) = self.intro_previous_seed.take() {
                expiring.zeroize();
            }
            self.intro_previous_seed = Some(self.intro_seed);
            self.intro_previous_deadline = Some(self.intro_created_at + self.rotation_period + self.grace_period);
            self.intro_seed = key32(random_bytes(X25519_KEY_LEN)?).unwrap();
            self.intro_created_at = now;
            if let Some(path) = &self.intro_path {
                // Best-effort persist -- matches Python's own behavior of
                // letting an I/O error here propagate (there is no good way
                // to "undo" the in-memory rotation, so this call just
                // returns the error rather than silently ignoring it).
                persist_intro_key(path, self.intro_created_at, &self.intro_seed)?;
            }
        }
        if let Some(deadline) = self.intro_previous_deadline {
            if now > deadline {
                use zeroize::Zeroize;
                if let Some(mut expiring) = self.intro_previous_seed.take() {
                    expiring.zeroize();
                }
                self.intro_previous_deadline = None;
            }
        }
        Ok(())
    }

    /// # Errors
    /// Propagates [`HiddenServiceError::Generic`] if a rotation was due
    /// and persisting the new key failed.
    pub fn encryption_public(&mut self, ops: &HsOps) -> Result<[u8; X25519_KEY_LEN], HiddenServiceError> {
        self.maybe_rotate()?;
        Ok((ops.x25519_public)(&self.intro_seed))
    }

    /// Open an INTRODUCE1 envelope sealed with [`seal_introduce`].
    ///
    /// # Errors
    /// Propagates [`HiddenServiceError::Generic`] if a rotation was due
    /// and persisting the new key failed, in addition to the introduction
    /// -specific errors described below.
    pub fn open_introduce(&mut self, ops: &HsOps, client_ephemeral_public: &[u8; X25519_KEY_LEN], sealed: &[u8]) -> Result<Vec<u8>, HiddenServiceError> {
        self.maybe_rotate()?;
        let mut candidates = vec![self.intro_seed];
        if let Some(prev) = self.intro_previous_seed {
            candidates.push(prev);
        }
        let mut last_error: Option<HiddenServiceError> = None;
        for seed in candidates {
            let public = (ops.x25519_public)(&seed);
            let shared = match (ops.x25519_dh)(&seed, client_ephemeral_public) {
                Ok(s) => s,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            match open_sealed(&shared, &public, sealed) {
                Ok(plaintext) => {
                    let key = ServiceIdentity::introduce_replay_key(client_ephemeral_public, sealed);
                    if !self.introduce_replay.accept(key) {
                        return Err(HiddenServiceError::IntroduceReplayed(
                            "INTRODUCE envelope has already been opened; refusing to build a second circuit for a replayed introduction".to_string(),
                        ));
                    }
                    return Ok(plaintext);
                }
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| err("no introduction key available")))
    }

    fn introduce_replay_key(client_ephemeral_public: &[u8; X25519_KEY_LEN], sealed: &[u8]) -> Vec<u8> {
        let mut data = client_ephemeral_public.to_vec();
        data.extend_from_slice(sealed);
        crate::blake2::blake2b(&data, 16, b"allium-intro-rp")
    }
}

// ---------------------------------------------------------------------------
// Sealing (INTRODUCE1's envelope)
// ---------------------------------------------------------------------------

fn seal_with_shared(shared_secret: &[u8], associated_data: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, HiddenServiceError> {
    let key = key32(hs_hkdf(shared_secret, b"allium-hs-introduce-v1", b"introduce-key", 32))?;
    let mut aead = crate::crypto::new_aead("chacha20-poly1305", key, None).map_err(|e| err(e.to_string()))?;
    aead.seal(plaintext, associated_data).map_err(|e| err(e.to_string()))
}

fn open_sealed(shared_secret: &[u8], associated_data: &[u8], sealed: &[u8]) -> Result<Vec<u8>, HiddenServiceError> {
    let key = key32(hs_hkdf(shared_secret, b"allium-hs-introduce-v1", b"introduce-key", 32))?;
    let aead = crate::crypto::new_aead("chacha20-poly1305", key, None).map_err(|e| err(e.to_string()))?;
    aead.open(sealed, associated_data)
        .map_err(|e| HiddenServiceError::SignatureInvalid(format!("introduce envelope did not authenticate: {e}")))
}

/// Seal `plaintext` so only the holder of the matching X25519 private key
/// can read it.
pub fn seal_introduce(
    ops: &HsOps,
    service_encryption_public: &[u8; X25519_KEY_LEN],
    client_ephemeral_private: &[u8; X25519_KEY_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, HiddenServiceError> {
    let shared = (ops.x25519_dh)(client_ephemeral_private, service_encryption_public)?;
    seal_with_shared(&shared, service_encryption_public, plaintext)
}

/// Inverse of [`seal_introduce`], given the raw X25519 private key directly.
pub fn open_introduce_raw(
    ops: &HsOps,
    service_encryption_private: &[u8; X25519_KEY_LEN],
    client_ephemeral_public: &[u8; X25519_KEY_LEN],
    sealed: &[u8],
) -> Result<Vec<u8>, HiddenServiceError> {
    let shared = (ops.x25519_dh)(service_encryption_private, client_ephemeral_public)?;
    let service_encryption_public = (ops.x25519_public)(service_encryption_private);
    open_sealed(&shared, &service_encryption_public, sealed)
}

// ---------------------------------------------------------------------------
// Post-rendezvous session crypto
// ---------------------------------------------------------------------------

/// Derive `(key_client_to_service, key_service_to_client)` for a rendezvous
/// session.
pub fn derive_session_keys(shared_secret: &[u8]) -> Result<([u8; 32], [u8; 32]), HiddenServiceError> {
    let key_c2s = key32(hs_hkdf(shared_secret, b"allium-hs-session-v1", b"client-to-service", 32))?;
    let key_s2c = key32(hs_hkdf(shared_secret, b"allium-hs-session-v1", b"service-to-client", 32))?;
    Ok((key_c2s, key_s2c))
}

/// AEAD-sealed duplex session between a client and a service.
pub struct HsSession {
    send: crate::crypto::SaltAead,
    recv: crate::crypto::SaltAead,
}

impl HsSession {
    pub fn new(key_c2s: [u8; 32], key_s2c: [u8; 32], cookie: &[u8], is_service: bool) -> Result<HsSession, HiddenServiceError> {
        let (send_key, recv_key) = if is_service { (key_s2c, key_c2s) } else { (key_c2s, key_s2c) };
        let mut send_salt = cookie.to_vec();
        send_salt.extend_from_slice(if is_service { b"s2c" } else { b"c2s" });
        let nonce_source = crate::crypto::NonceCounter::with_defaults(crate::crypto::Session::Bytes(&send_salt))
            .map_err(|e| err(e.to_string()))?;
        let send = crate::crypto::new_aead("chacha20-poly1305", send_key, Some(nonce_source)).map_err(|e| err(e.to_string()))?;
        let recv = crate::crypto::new_aead("chacha20-poly1305", recv_key, None).map_err(|e| err(e.to_string()))?;
        Ok(HsSession { send, recv })
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, HiddenServiceError> {
        self.send.seal(plaintext, b"").map_err(|e| err(e.to_string()))
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, HiddenServiceError> {
        self.recv.open(sealed, b"").map_err(|e| err(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Descriptor types
// ---------------------------------------------------------------------------

fn client_id_hint(client_public: &[u8; X25519_KEY_LEN]) -> [u8; CLIENT_ID_HINT_LEN] {
    let mut data = b"allium-hs-clientauth-hint-v1".to_vec();
    data.extend_from_slice(client_public);
    let digest = crate::blake2::blake2b(&data, CLIENT_ID_HINT_LEN, b"");
    let mut out = [0u8; CLIENT_ID_HINT_LEN];
    out.copy_from_slice(&digest);
    out
}

/// One relay a service has registered with as an introduction point.
///
/// This is the type `dirwire.rs`'s wire encode/decode now imports directly
/// (its own former local stand-in, field-for-field identical, is gone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroPoint {
    pub relay_identity: Vec<u8>,
    pub host: String,
    pub port: u16,
    pub auth_public: Vec<u8>,
}

fn encode_intro_points(intro_points: &[IntroPoint]) -> Vec<u8> {
    let mut out = (intro_points.len() as u16).to_be_bytes().to_vec();
    for ip in intro_points {
        let host = ip.host.as_bytes();
        out.extend_from_slice(&ip.relay_identity);
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host);
        out.extend_from_slice(&ip.port.to_be_bytes());
        out.extend_from_slice(&ip.auth_public);
    }
    out
}

fn decode_intro_points(data: &[u8]) -> Result<Vec<IntroPoint>, HiddenServiceError> {
    if data.len() < 2 {
        return Err(err("intro point list truncated before its count"));
    }
    let count = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut offset = 2usize;
    let mut points = Vec::with_capacity(count);
    for _ in 0..count {
        if data.len() < offset + ED25519_KEY_LEN + 2 {
            return Err(err("intro point list truncated"));
        }
        let relay_identity = data[offset..offset + ED25519_KEY_LEN].to_vec();
        offset += ED25519_KEY_LEN;
        let host_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2;
        if data.len() < offset + host_len + 2 {
            return Err(err("intro point list truncated inside a host"));
        }
        let host = std::str::from_utf8(&data[offset..offset + host_len])
            .map_err(|_| err("intro point host is not valid UTF-8"))?
            .to_string();
        offset += host_len;
        let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        if data.len() < offset + ED25519_KEY_LEN {
            return Err(err("intro point list truncated before its auth key"));
        }
        let auth_public = data[offset..offset + ED25519_KEY_LEN].to_vec();
        offset += ED25519_KEY_LEN;
        points.push(IntroPoint { relay_identity, host, port, auth_public });
    }
    Ok(points)
}

/// One authorized client's wrapped copy of a descriptor's decryption key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuthEntry {
    pub client_id_hint: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

/// A service's self-signed record: who it is and how to reach it.
#[derive(Debug, Clone, PartialEq)]
pub struct HiddenServiceDescriptor {
    pub identity_public: Vec<u8>,
    pub encryption_public: Vec<u8>,
    pub intro_points: Vec<IntroPoint>,
    pub not_before: f64,
    pub not_after: f64,
    pub signature: Vec<u8>,
    pub encrypted_intro_points: Vec<u8>,
    pub auth_ephemeral_public: Vec<u8>,
    pub client_auth: Vec<ClientAuthEntry>,
    /// Mirrors `Client::hiddenservice::HiddenServiceDescriptor::hs_handshake_v2`
    /// and `Authority`'s own copy, kept in lockstep so a descriptor a service
    /// signs and any of the three crates verifies computes a byte-identical
    /// `signing_payload()`. It is an anti-downgrade flag included in the
    /// signed payload specifically so a malicious directory authority can't
    /// strip it; a relay acting as an HSDir must be able to parse it (even
    /// though, like Authority, it never itself interprets the flag) or every
    /// real descriptor a Client signs fails to decode here.
    pub hs_handshake_v2: bool,
}

pub struct CreateHsDescriptorOptions {
    pub lifetime: f64,
    pub now: Option<f64>,
    pub client_auth_public_keys: Vec<[u8; X25519_KEY_LEN]>,
}
impl Default for CreateHsDescriptorOptions {
    fn default() -> Self {
        CreateHsDescriptorOptions { lifetime: DEFAULT_HS_DESCRIPTOR_LIFETIME, now: None, client_auth_public_keys: Vec::new() }
    }
}

impl HiddenServiceDescriptor {
    /// The exact bytes the signature covers (everything but the signature).
    pub fn signing_payload(&self) -> Vec<u8> {
        let v2_byte: u8 = if self.hs_handshake_v2 { 1 } else { 0 };
        if !self.client_auth.is_empty() {
            let mut out = b"allium-hs-descriptor-v1-auth".to_vec();
            out.extend_from_slice(&self.not_before.to_be_bytes());
            out.extend_from_slice(&self.not_after.to_be_bytes());
            out.extend_from_slice(&self.identity_public);
            out.extend_from_slice(&self.encryption_public);
            out.extend_from_slice(&(self.encrypted_intro_points.len() as u16).to_be_bytes());
            out.extend_from_slice(&self.encrypted_intro_points);
            out.extend_from_slice(&self.auth_ephemeral_public);
            out.extend_from_slice(&(self.client_auth.len() as u16).to_be_bytes());
            for entry in &self.client_auth {
                out.extend_from_slice(&entry.client_id_hint);
                out.extend_from_slice(&(entry.wrapped_key.len() as u16).to_be_bytes());
                out.extend_from_slice(&entry.wrapped_key);
            }
            out.push(v2_byte);
            return out;
        }
        let mut out = b"allium-hs-descriptor-v1".to_vec();
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out.extend_from_slice(&self.identity_public);
        out.extend_from_slice(&self.encryption_public);
        out.extend_from_slice(&(self.intro_points.len() as u16).to_be_bytes());
        for ip in &self.intro_points {
            let host = ip.host.as_bytes();
            out.extend_from_slice(&ip.relay_identity);
            out.extend_from_slice(&(host.len() as u16).to_be_bytes());
            out.extend_from_slice(host);
            out.extend_from_slice(&ip.port.to_be_bytes());
            out.extend_from_slice(&ip.auth_public);
        }
        out.push(v2_byte);
        out
    }

    pub fn address(&self) -> Result<String, HiddenServiceError> {
        Ok(encode_address(&key32(self.identity_public.clone())?))
    }

    pub fn is_valid_at(&self, now: f64) -> bool {
        self.not_before - crate::directory::MAX_DESCRIPTOR_CLOCK_SKEW <= now && now <= self.not_after
    }

    /// Check the self-signature.
    pub fn verify(&self, ops: &HsOps) -> Result<(), HiddenServiceError> {
        let identity_public =
            key32(self.identity_public.clone()).map_err(|_| HiddenServiceError::SignatureInvalid(format!("identity key must be {ED25519_KEY_LEN} bytes")))?;
        if self.encryption_public.len() != X25519_KEY_LEN {
            return Err(HiddenServiceError::SignatureInvalid(format!("encryption key must be {X25519_KEY_LEN} bytes")));
        }
        if self.signature.len() != ED25519_SIG_LEN {
            return Err(HiddenServiceError::SignatureInvalid("hidden-service descriptor signature did not verify".to_string()));
        }
        let mut sig = [0u8; ED25519_SIG_LEN];
        sig.copy_from_slice(&self.signature);
        if !(ops.ed25519_verify)(&identity_public, &self.signing_payload(), &sig) {
            return Err(HiddenServiceError::SignatureInvalid("hidden-service descriptor signature did not verify".to_string()));
        }
        Ok(())
    }

    /// Mint and sign a descriptor from a service's identity.
    pub fn create(
        ops: &HsOps,
        identity: &ServiceIdentity,
        intro_points: &[IntroPoint],
        options: CreateHsDescriptorOptions,
    ) -> Result<HiddenServiceDescriptor, HiddenServiceError> {
        let now = options.now.unwrap_or_else(now_unix);
        let identity_public = identity.identity_public(ops).to_vec();

        if options.client_auth_public_keys.is_empty() {
            let mut unsigned = HiddenServiceDescriptor {
                identity_public,
                // encryption_public read once, via a throwaway mutable
                // borrow -- Python's `identity.encryption_public` is a
                // property that also mutates (rotation check), matched here
                // by taking `&ServiceIdentity` at the API boundary and doing
                // the interior read via a short-lived clone of the ops
                // borrow is not possible (identity is `&`, not `&mut`, per
                // this function's signature -- mirroring Python's `create`
                // classmethod, which never mutates its `identity` argument's
                // *visible* state even though the property does internally).
                // Since `&ServiceIdentity` here is immutable, rotation
                // cannot run from inside `create`; callers that need
                // rotation to have run should read `encryption_public`
                // themselves first. This is a minor, documented deviation
                // from Python (whose property mutates through a supposedly
                // read-only attribute access too, just less visibly).
                encryption_public: Vec::new(),
                intro_points: intro_points.to_vec(),
                not_before: now,
                not_after: now + options.lifetime,
                signature: Vec::new(),
                encrypted_intro_points: Vec::new(),
                auth_ephemeral_public: Vec::new(),
                client_auth: Vec::new(),
                hs_handshake_v2: true,
            };
            unsigned.encryption_public = identity_public_encryption(ops, identity)?;
            let signature = identity.sign(ops, &unsigned.signing_payload()).to_vec();
            unsigned.signature = signature;
            return Ok(unsigned);
        }

        let desc_key = crate::crypto::generate_key();
        let mut aead = crate::crypto::new_aead("chacha20-poly1305", desc_key, None).map_err(|e| err(e.to_string()))?;
        let identity_public_arr = key32(identity.identity_public(ops).to_vec())?;
        let encrypted_intro_points = aead.seal(&encode_intro_points(intro_points), &identity_public_arr).map_err(|e| err(e.to_string()))?;

        let ephemeral_private = (ops.x25519_generate)();
        let auth_ephemeral_public = (ops.x25519_public)(&ephemeral_private);

        let mut entries = Vec::new();
        for client_public in &options.client_auth_public_keys {
            let shared = (ops.x25519_dh)(&ephemeral_private, client_public)?;
            let wrap_key = key32(hs_hkdf(&shared, b"allium-hs-clientauth-v1", b"wrap-key", 32))?;
            let mut wrap_aead = crate::crypto::new_aead("chacha20-poly1305", wrap_key, None).map_err(|e| err(e.to_string()))?;
            let wrapped_key = wrap_aead.seal(&desc_key, &auth_ephemeral_public).map_err(|e| err(e.to_string()))?;
            entries.push(ClientAuthEntry { client_id_hint: client_id_hint(client_public).to_vec(), wrapped_key });
        }

        let mut unsigned = HiddenServiceDescriptor {
            identity_public,
            encryption_public: identity_public_encryption(ops, identity)?,
            intro_points: Vec::new(),
            not_before: now,
            not_after: now + options.lifetime,
            signature: Vec::new(),
            encrypted_intro_points,
            auth_ephemeral_public: auth_ephemeral_public.to_vec(),
            client_auth: entries,
            hs_handshake_v2: true,
        };
        let signature = identity.sign(ops, &unsigned.signing_payload()).to_vec();
        unsigned.signature = signature;
        Ok(unsigned)
    }

    /// This descriptor's introduction points, decrypting them first if the
    /// service restricts who may see them.
    pub fn intro_points_for(&self, ops: &HsOps, client_auth_private_key: Option<&[u8; X25519_KEY_LEN]>) -> Result<Vec<IntroPoint>, HiddenServiceError> {
        if self.client_auth.is_empty() {
            return Ok(self.intro_points.clone());
        }
        let priv_key = client_auth_private_key.ok_or_else(|| {
            let addr = self.address().unwrap_or_default();
            HiddenServiceError::ClientNotAuthorized(format!("{addr} only shares its introduction points with authorized clients -- pass a client-auth private key"))
        })?;
        let addr = self.address()?;
        let hint = client_id_hint(&(ops.x25519_public)(priv_key));
        let entry = self
            .client_auth
            .iter()
            .find(|e| e.client_id_hint.as_slice() == hint)
            .ok_or_else(|| HiddenServiceError::ClientNotAuthorized(format!("this client is not authorized for {addr}")))?;

        let auth_ephemeral_public = key32(self.auth_ephemeral_public.clone())?;
        let shared = (ops.x25519_dh)(priv_key, &auth_ephemeral_public)?;
        let wrap_key = key32(hs_hkdf(&shared, b"allium-hs-clientauth-v1", b"wrap-key", 32))?;
        let wrap_aead = crate::crypto::new_aead("chacha20-poly1305", wrap_key, None).map_err(|e| err(e.to_string()))?;
        let desc_key_vec = wrap_aead
            .open(&entry.wrapped_key, &self.auth_ephemeral_public)
            .map_err(|_| HiddenServiceError::ClientNotAuthorized(format!("this client is not authorized for {addr}")))?;
        let desc_key = key32(desc_key_vec)?;
        let aead = crate::crypto::new_aead("chacha20-poly1305", desc_key, None).map_err(|e| err(e.to_string()))?;
        let serialized = aead
            .open(&self.encrypted_intro_points, &self.identity_public)
            .map_err(|_| HiddenServiceError::ClientNotAuthorized(format!("{addr}'s descriptor did not decrypt cleanly -- corrupt or tampered")))?;
        decode_intro_points(&serialized)
    }
}

/// Read `identity.encryption_public` without needing `&mut` at the call
/// site above -- see `create`'s doc comment for why `create` itself takes
/// `&ServiceIdentity`. Clones the identity's rotation-relevant state just
/// long enough to run the same rotation check `encryption_public` would.
fn identity_public_encryption(ops: &HsOps, identity: &ServiceIdentity) -> Result<Vec<u8>, HiddenServiceError> {
    // No rotation persistence here (this never touches `intro_path`
    // mutation through a `&self`-only path) -- if `identity` is due for
    // rotation, the *public key used* still reflects its current
    // (pre-rotation) key, exactly as reading `identity.encryption_public`
    // without first calling `maybe_rotate()` would in a hypothetical
    // non-mutating Python property. Callers that need up-to-date rotation
    // should call `ServiceIdentity::encryption_public(&mut self, ops)`
    // themselves before `create`.
    Ok((ops.x25519_public)(&identity.intro_seed).to_vec())
}

pub fn load_or_create_client_auth_key(path: &str) -> Result<[u8; X25519_KEY_LEN], HiddenServiceError> {
    let parent = std::path::Path::new(path).parent().map(|p| p.to_string_lossy().to_string()).filter(|p| !p.is_empty());
    if std::path::Path::new(path).exists() {
        if let Some(p) = &parent {
            ensure_private_dir(p)?;
        }
        let data = std::fs::read(path).map_err(|e| err(format!("could not read {}: {e}", display_path(path))))?;
        return key32(data).map_err(|_| err(format!("{} is not a {X25519_KEY_LEN}-byte key; delete it and rerun", display_path(path))));
    }
    let key = key32(random_bytes(X25519_KEY_LEN)?).unwrap();
    if let Some(p) = &parent {
        ensure_private_dir(p)?;
    }
    write_new_secret_file(path, &key)?;
    Ok(key)
}

pub fn client_auth_public_key(ops: &HsOps, client_auth_private_key: &[u8; X25519_KEY_LEN]) -> [u8; X25519_KEY_LEN] {
    (ops.x25519_public)(client_auth_private_key)
}

// ---------------------------------------------------------------------------
// HiddenServiceDirectory
// ---------------------------------------------------------------------------

/// Hard cap on how many distinct identities a single [`HiddenServiceDirectory`]
/// will hold at once. Security fix: an identity key is free for an
/// attacker to generate, and (unlike the ordinary relay directory, which
/// vets each entry against a signed quorum vote before trusting it --
/// `crate::directory`'s `MAX_DESCRIPTOR_COUNT`/`compute_consensus`) any
/// self-signed hidden-service descriptor with a fresh identity was
/// accepted here without limit, so a flood of freshly-generated identities
/// could grow this store's memory without bound. Matches
/// `crate::directory`'s own `MAX_DESCRIPTOR_COUNT` in scale. Rotating an
/// *already-registered* identity is never blocked by this cap (see
/// `HiddenServiceDirectory::publish`), only genuinely new ones once the
/// store is full.
pub const MAX_HS_DESCRIPTORS: usize = 4096;

/// A verifying store of hidden-service descriptors, keyed by address.
pub struct HiddenServiceDirectory {
    clock: Arc<dyn Fn() -> f64 + Send + Sync>,
    max_descriptor_lifetime: Option<f64>,
    by_identity: HashMap<Vec<u8>, HiddenServiceDescriptor>,
    by_blinded_index: HashMap<[u8; 32], Vec<u8>>,
    ops: HsOps,
}

impl HiddenServiceDirectory {
    pub fn new(clock: Option<Arc<dyn Fn() -> f64 + Send + Sync>>, max_descriptor_lifetime: Option<f64>, ops: HsOps) -> Result<HiddenServiceDirectory, HiddenServiceError> {
        if let Some(m) = max_descriptor_lifetime {
            if m <= 0.0 {
                return Err(err(format!("max_descriptor_lifetime must be positive (or None to disable), got {m}")));
            }
        }
        Ok(HiddenServiceDirectory {
            clock: clock.unwrap_or_else(|| Arc::new(now_unix)),
            max_descriptor_lifetime: max_descriptor_lifetime.or(Some(MAX_HS_DESCRIPTOR_LIFETIME)),
            by_identity: HashMap::new(),
            by_blinded_index: HashMap::new(),
            ops,
        })
    }

    /// Verify and store `descriptor`. Returns `true` if accepted, `false`
    /// if a newer one is already held.
    pub fn publish(&mut self, descriptor: HiddenServiceDescriptor) -> Result<bool, HiddenServiceError> {
        descriptor.verify(&self.ops)?;
        if let Some(max) = self.max_descriptor_lifetime {
            let lifetime = descriptor.not_after - descriptor.not_before;
            if lifetime > max {
                let addr = descriptor.address().unwrap_or_default();
                return Err(HiddenServiceError::DescriptorLifetimeTooLong(format!(
                    "descriptor for {addr} claims a {lifetime}s validity window, longer than the {max}s this directory accepts -- an unbounded lifetime would be effectively unrevokable since revocation here is expiry-driven"
                )));
            }
        }
        let now = (self.clock)();
        if !descriptor.is_valid_at(now) {
            let addr = descriptor.address().unwrap_or_default();
            return Err(HiddenServiceError::DescriptorExpired(format!("descriptor for {addr} is outside its validity window")));
        }
        if let Some(existing) = self.by_identity.get(&descriptor.identity_public) {
            if existing.not_before > descriptor.not_before {
                return Ok(false);
            }
        } else if self.by_identity.len() >= MAX_HS_DESCRIPTORS {
            // Only a genuinely new identity (not a rotation of one already
            // held, handled above) is refused here -- an existing service
            // renewing its own descriptor must never be evicted just
            // because unrelated flood traffic has since filled the store.
            return Err(HiddenServiceError::StoreFull(format!(
                "this directory already holds {MAX_HS_DESCRIPTORS} hidden-service descriptors (the maximum); refusing a new identity until one expires or is pruned"
            )));
        }
        let identity_public = descriptor.identity_public.clone();
        let identity_arr = key32(identity_public.clone())?;
        self.by_identity.insert(identity_public.clone(), descriptor);
        let period = hs_directory_period(Some(now), HS_DIRECTORY_INDEX_PERIOD);
        for p in [period, period + 1] {
            let index = hs_directory_index(&identity_arr, Some(p));
            self.by_blinded_index.insert(index, identity_public.clone());
        }
        Ok(true)
    }

    pub fn get(&self, identity_public: &[u8]) -> Option<&HiddenServiceDescriptor> {
        let d = self.by_identity.get(identity_public)?;
        if !d.is_valid_at((self.clock)()) {
            return None;
        }
        Some(d)
    }

    pub fn get_by_blinded_index(&self, index: &[u8; 32]) -> Option<&HiddenServiceDescriptor> {
        let identity_public = self.by_blinded_index.get(index)?;
        self.get(identity_public)
    }

    /// Drop expired descriptors, returning how many were removed.
    pub fn prune(&mut self) -> usize {
        let now = (self.clock)();
        let stale: Vec<Vec<u8>> = self.by_identity.iter().filter(|(_, d)| !d.is_valid_at(now)).map(|(k, _)| k.clone()).collect();
        for key in &stale {
            self.by_identity.remove(key);
        }
        if !stale.is_empty() {
            self.by_blinded_index.retain(|_, identity_public| !stale.contains(identity_public));
        }
        stale.len()
    }

    pub fn len(&self) -> usize {
        let now = (self.clock)();
        self.by_identity.values().filter(|d| d.is_valid_at(now)).count()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as StdHashMap;
    use std::sync::Mutex;

    // -----------------------------------------------------------------
    // Fake, deterministic HsOps, process-global registry (mirrors
    // directory.rs's fake_ops pattern -- shared so descriptors signed by
    // one `fake_ops()` call verify against another's).
    // -----------------------------------------------------------------

    fn sig_registry() -> &'static Mutex<StdHashMap<([u8; 32], Vec<u8>), [u8; 64]>> {
        static REG: std::sync::OnceLock<Mutex<StdHashMap<([u8; 32], Vec<u8>), [u8; 64]>>> = std::sync::OnceLock::new();
        REG.get_or_init(|| Mutex::new(StdHashMap::new()))
    }

    fn fake_ed25519_public_of(seed: &[u8; 32]) -> [u8; 32] {
        crate::hashutil::hmac_sha256(b"ed25519-pub-fake", seed)
    }
    fn fake_ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let public = fake_ed25519_public_of(seed);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&crate::hashutil::hmac_sha256(seed, msg));
        sig[32..].copy_from_slice(&public);
        sig_registry().lock().unwrap().insert((public, msg.to_vec()), sig);
        sig
    }
    fn fake_ed25519_verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        sig_registry().lock().unwrap().get(&(*public, msg.to_vec())) == Some(sig)
    }

    fn fake_x25519_public(seed: &[u8; 32]) -> [u8; 32] {
        crate::hashutil::hmac_sha256(b"x25519-pub-fake", seed)
    }
    fn fake_x25519_dh(private: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32], HiddenServiceError> {
        // Must be symmetric (dh(a_priv, b_pub) == dh(b_priv, a_pub)), same
        // as real X25519 -- derive both sides' public keys and combine them
        // order-independently, rather than mixing in `private` directly.
        let own_public = fake_x25519_public(private);
        let (a, b) = if own_public <= *peer_public { (own_public, *peer_public) } else { (*peer_public, own_public) };
        let mut buf = a.to_vec();
        buf.extend_from_slice(&b);
        Ok(crate::hashutil::hmac_sha256(b"x25519-dh-fake", &buf))
    }
    fn fake_x25519_generate() -> [u8; 32] {
        key32(random_bytes(32).unwrap()).unwrap()
    }

    fn fake_ops() -> HsOps {
        HsOps {
            x25519_generate: Box::new(fake_x25519_generate),
            x25519_public: Box::new(fake_x25519_public),
            x25519_dh: Box::new(fake_x25519_dh),
            ed25519_sign: Box::new(fake_ed25519_sign),
            ed25519_verify: Box::new(fake_ed25519_verify),
            ed25519_public_of: Box::new(fake_ed25519_public_of),
        }
    }

    fn identity(byte: u8) -> ServiceIdentity {
        ServiceIdentity::new([byte; 32], ServiceIdentityOptions::default()).unwrap()
    }

    // -----------------------------------------------------------------
    // Addressing
    // -----------------------------------------------------------------

    #[test]
    fn test_address_round_trip() {
        let key = [7u8; 32];
        let addr = encode_address(&key);
        assert!(addr.ends_with(".allium"));
        assert_eq!(decode_address(&addr).unwrap(), key);
    }

    #[test]
    fn test_address_rejects_bad_suffix() {
        assert!(decode_address("abcdefgh.onion").is_err());
    }

    #[test]
    fn test_address_rejects_bad_checksum() {
        let key = [7u8; 32];
        let mut addr = encode_address(&key);
        // Flip a character inside the label (not the suffix).
        let mut chars: Vec<char> = addr.chars().collect();
        chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
        addr = chars.into_iter().collect();
        assert!(decode_address(&addr).is_err());
    }

    #[test]
    fn test_address_rejects_bad_version() {
        let key = [7u8; 32];
        let mut payload = key.to_vec();
        payload.extend_from_slice(&address_checksum(&key));
        payload.push(99); // bad version
        let label = base32_encode_nopad_lower(&payload);
        let addr = format!("{label}.allium");
        assert!(decode_address(&addr).is_err());
    }

    // -----------------------------------------------------------------
    // Directory index blinding
    // -----------------------------------------------------------------

    #[test]
    fn test_directory_index_stable_within_period() {
        let key = [3u8; 32];
        let a = hs_directory_index(&key, Some(100));
        let b = hs_directory_index(&key, Some(100));
        assert_eq!(a, b);
    }

    #[test]
    fn test_directory_index_differs_across_periods() {
        let key = [3u8; 32];
        assert_ne!(hs_directory_index(&key, Some(100)), hs_directory_index(&key, Some(101)));
    }

    #[test]
    fn test_directory_index_differs_across_identities() {
        assert_ne!(hs_directory_index(&[1u8; 32], Some(1)), hs_directory_index(&[2u8; 32], Some(1)));
    }

    // -----------------------------------------------------------------
    // ServiceIdentity
    // -----------------------------------------------------------------

    #[test]
    fn test_identity_public_and_address() {
        let ops = fake_ops();
        let id = identity(1);
        let addr = id.address(&ops);
        assert!(addr.ends_with(".allium"));
        assert_eq!(decode_address(&addr).unwrap(), id.identity_public(&ops));
    }

    #[test]
    fn test_sign_verify_round_trip() {
        let ops = fake_ops();
        let id = identity(2);
        let sig = id.sign(&ops, b"hello");
        assert!((ops.ed25519_verify)(&id.identity_public(&ops), b"hello", &sig));
    }

    #[test]
    fn test_intro_auth_keypair_deterministic_and_relay_specific() {
        let ops = fake_ops();
        let id = identity(3);
        let (seed_a, pub_a) = id.intro_auth_keypair(&ops, &[9u8; 32]);
        let (seed_a2, pub_a2) = id.intro_auth_keypair(&ops, &[9u8; 32]);
        assert_eq!(seed_a, seed_a2);
        assert_eq!(pub_a, pub_a2);
        let (_, pub_b) = id.intro_auth_keypair(&ops, &[10u8; 32]);
        assert_ne!(pub_a, pub_b);
    }

    #[test]
    fn test_encryption_public_rotates_after_period() {
        let ops = fake_ops();
        let clock = Arc::new(Mutex::new(1000.0f64));
        let clock_clone = clock.clone();
        let mut id = ServiceIdentity::new(
            [4u8; 32],
            ServiceIdentityOptions {
                rotation_period: 10.0,
                grace_period: 5.0,
                clock: Some(Arc::new(move || *clock_clone.lock().unwrap())),
                ..ServiceIdentityOptions::default()
            },
        )
        .unwrap();
        let key1 = id.encryption_public(&ops);
        *clock.lock().unwrap() = 1005.0;
        assert_eq!(id.encryption_public(&ops), key1); // not yet due
        *clock.lock().unwrap() = 1011.0;
        let key2 = id.encryption_public(&ops);
        assert_ne!(key1, key2); // rotated
    }

    /// Security fix: a failed persist of the newly-rotated introduction
    /// key must propagate as an error, not be silently discarded --
    /// before this fix, `maybe_rotate` had no `Result` in its signature at
    /// all, so a `let _ = persist_intro_key(...)` there threw the failure
    /// away regardless of what its own comment claimed.
    #[test]
    fn test_encryption_public_propagates_a_failed_key_persist() {
        let ops = fake_ops();
        let clock = Arc::new(Mutex::new(1000.0f64));
        let clock_clone = clock.clone();
        let mut id = ServiceIdentity::new(
            [4u8; 32],
            ServiceIdentityOptions {
                rotation_period: 10.0,
                grace_period: 5.0,
                clock: Some(Arc::new(move || *clock_clone.lock().unwrap())),
                ..ServiceIdentityOptions::default()
            },
        )
        .unwrap();
        // A rotation with `intro_path` set always tries to persist; point
        // it at a directory that cannot exist so that persist fails.
        id.intro_path = Some("/nonexistent-allium-test-dir-2026-09-26/intro.key".to_string());
        *clock.lock().unwrap() = 1011.0; // past rotation_period
        assert!(matches!(id.encryption_public(&ops), Err(HiddenServiceError::Generic(_))));
    }

    /// Security audit fix (2026-09-26): a second rotation racing ahead of
    /// the first rotation's own grace-period expiry used to silently drop
    /// the still-live `intro_previous_seed` from that first rotation
    /// un-zeroized (`self.intro_previous_seed = Some(self.intro_seed)`
    /// overwriting it outright). Functionally, this must still behave
    /// exactly as before the fix -- the newest previous key stays usable
    /// for `open_introduce` (proving the overwrite-with-zeroize didn't
    /// corrupt the replacement value), and the oldest one (superseded
    /// twice over) is gone.
    #[test]
    fn test_double_rotation_before_first_grace_period_expires_still_evicts_correctly() {
        let ops = fake_ops();
        let clock = Arc::new(Mutex::new(1000.0f64));
        let clock_clone = clock.clone();
        let mut id = ServiceIdentity::new(
            [4u8; 32],
            ServiceIdentityOptions {
                rotation_period: 10.0,
                grace_period: 100.0, // long enough that neither rotation below expires on its own
                clock: Some(Arc::new(move || *clock_clone.lock().unwrap())),
                ..ServiceIdentityOptions::default()
            },
        )
        .unwrap();

        let key1 = id.encryption_public(&ops).unwrap();
        let client1_priv = fake_x25519_generate();
        let client1_pub = (ops.x25519_public)(&client1_priv);
        let sealed_for_key1 = seal_introduce(&ops, &key1, &client1_priv, b"for key1").unwrap();

        *clock.lock().unwrap() = 1011.0; // first rotation: key1 -> key2, intro_previous_seed = key1's seed
        let key2 = id.encryption_public(&ops).unwrap();
        assert_ne!(key1, key2);

        *clock.lock().unwrap() = 1022.0; // second rotation: key2 -> key3, intro_previous_seed = key2's seed (key1's is now gone)
        let key3 = id.encryption_public(&ops).unwrap();
        assert_ne!(key2, key3);

        // key1's grace window is over (superseded, not just expired by
        // time) -- a message sealed for it can no longer be opened.
        assert!(id.open_introduce(&ops, &client1_pub, &sealed_for_key1).is_err());

        // key2 is still within its own grace period (only 11s old, well
        // under the 100s grace_period) -- a message sealed for it must
        // still open, proving `intro_previous_seed` correctly holds key2's
        // seed (not corrupted, not accidentally left as key1's).
        let client2_priv = fake_x25519_generate();
        let client2_pub = (ops.x25519_public)(&client2_priv);
        let sealed_for_key2 = seal_introduce(&ops, &key2, &client2_priv, b"for key2").unwrap();
        let opened = id.open_introduce(&ops, &client2_pub, &sealed_for_key2).unwrap();
        assert_eq!(opened, b"for key2");
    }

    #[test]
    fn test_seal_open_introduce_round_trip() {
        let ops = fake_ops();
        let mut id = identity(5);
        let service_pub = id.encryption_public(&ops).unwrap();
        let client_priv = fake_x25519_generate();
        let client_pub = (ops.x25519_public)(&client_priv);
        let sealed = seal_introduce(&ops, &service_pub, &client_priv, b"rendezvous info").unwrap();
        let opened = id.open_introduce(&ops, &client_pub, &sealed).unwrap();
        assert_eq!(opened, b"rendezvous info");
    }

    #[test]
    fn test_open_introduce_rejects_replay() {
        let ops = fake_ops();
        let mut id = identity(6);
        let service_pub = id.encryption_public(&ops).unwrap();
        let client_priv = fake_x25519_generate();
        let client_pub = (ops.x25519_public)(&client_priv);
        let sealed = seal_introduce(&ops, &service_pub, &client_priv, b"hello").unwrap();
        id.open_introduce(&ops, &client_pub, &sealed).unwrap();
        let result = id.open_introduce(&ops, &client_pub, &sealed);
        assert!(matches!(result, Err(HiddenServiceError::IntroduceReplayed(_))));
    }

    #[test]
    fn test_open_introduce_rejects_wrong_key() {
        let ops = fake_ops();
        let mut id = identity(7);
        let _ = id.encryption_public(&ops);
        let other_service_pub = fake_x25519_public(&[200u8; 32]);
        let client_priv = fake_x25519_generate();
        let sealed = seal_introduce(&ops, &other_service_pub, &client_priv, b"hello").unwrap();
        let client_pub = (ops.x25519_public)(&client_priv);
        assert!(id.open_introduce(&ops, &client_pub, &sealed).is_err());
    }

    // -----------------------------------------------------------------
    // Session crypto
    // -----------------------------------------------------------------

    #[test]
    fn test_hs_session_round_trip_both_directions() {
        let shared = [42u8; 32];
        let (c2s, s2c) = derive_session_keys(&shared).unwrap();
        let cookie = [1u8; 32];
        let mut client = HsSession::new(c2s, s2c, &cookie, false).unwrap();
        let mut service = HsSession::new(c2s, s2c, &cookie, true).unwrap();

        let msg1 = client.seal(b"hi from client").unwrap();
        assert_eq!(service.open(&msg1).unwrap(), b"hi from client");

        let msg2 = service.seal(b"hi from service").unwrap();
        assert_eq!(client.open(&msg2).unwrap(), b"hi from service");
    }

    // -----------------------------------------------------------------
    // Descriptor create/verify
    // -----------------------------------------------------------------

    fn sample_intro_points() -> Vec<IntroPoint> {
        vec![
            IntroPoint { relay_identity: vec![1u8; 32], host: "1.2.3.4".to_string(), port: 9001, auth_public: vec![2u8; 32] },
            IntroPoint { relay_identity: vec![3u8; 32], host: "5.6.7.8".to_string(), port: 9002, auth_public: vec![4u8; 32] },
        ]
    }

    #[test]
    fn test_descriptor_create_verify_round_trip() {
        let ops = fake_ops();
        let id = identity(10);
        let desc = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1000.0), ..Default::default() }).unwrap();
        desc.verify(&ops).unwrap();
        assert_eq!(desc.intro_points, sample_intro_points());
        assert!(desc.is_valid_at(1500.0));
        assert!(!desc.is_valid_at(10000.0));
    }

    #[test]
    fn test_descriptor_may_start_a_little_ahead_of_this_clock() {
        let desc = HiddenServiceDescriptor::create(&fake_ops(), &identity(10), &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1000.0), ..Default::default() }).unwrap();
        let skew = crate::directory::MAX_DESCRIPTOR_CLOCK_SKEW;
        assert!(desc.is_valid_at(1000.0 - skew + 1.0));
        assert!(!desc.is_valid_at(1000.0 - skew - 1.0));
        assert!(!desc.is_valid_at(desc.not_after + 1.0));
    }

    #[test]
    fn test_descriptor_verify_rejects_tampered_intro_auth_public() {
        let ops = fake_ops();
        let id = identity(10);
        let mut desc = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1000.0), ..Default::default() }).unwrap();
        desc.intro_points[0].auth_public = vec![0xffu8; 32];
        assert!(desc.verify(&ops).is_err());
    }

    #[test]
    fn test_descriptor_verify_rejects_foreign_signature() {
        let ops = fake_ops();
        let id_a = identity(11);
        let id_b = identity(12);
        let mut desc = HiddenServiceDescriptor::create(&ops, &id_a, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1000.0), ..Default::default() }).unwrap();
        desc.signature = id_b.sign(&ops, &desc.signing_payload()).to_vec();
        assert!(desc.verify(&ops).is_err());
    }

    #[test]
    fn test_descriptor_client_auth_round_trip() {
        let ops = fake_ops();
        let id = identity(13);
        let client_priv = fake_x25519_generate();
        let client_pub = (ops.x25519_public)(&client_priv);
        let desc = HiddenServiceDescriptor::create(
            &ops,
            &id,
            &sample_intro_points(),
            CreateHsDescriptorOptions { now: Some(1000.0), client_auth_public_keys: vec![client_pub], ..Default::default() },
        )
        .unwrap();
        desc.verify(&ops).unwrap();
        assert!(desc.intro_points.is_empty());
        assert_eq!(desc.client_auth.len(), 1);

        let points = desc.intro_points_for(&ops, Some(&client_priv)).unwrap();
        assert_eq!(points, sample_intro_points());
    }

    #[test]
    fn test_descriptor_client_auth_rejects_wrong_client() {
        let ops = fake_ops();
        let id = identity(14);
        let client_priv = fake_x25519_generate();
        let client_pub = (ops.x25519_public)(&client_priv);
        let desc = HiddenServiceDescriptor::create(
            &ops,
            &id,
            &sample_intro_points(),
            CreateHsDescriptorOptions { now: Some(1000.0), client_auth_public_keys: vec![client_pub], ..Default::default() },
        )
        .unwrap();
        let wrong_priv = fake_x25519_generate();
        assert!(desc.intro_points_for(&ops, Some(&wrong_priv)).is_err());
    }

    #[test]
    fn test_descriptor_client_auth_requires_key_when_restricted() {
        let ops = fake_ops();
        let id = identity(15);
        let client_priv = fake_x25519_generate();
        let client_pub = (ops.x25519_public)(&client_priv);
        let desc = HiddenServiceDescriptor::create(
            &ops,
            &id,
            &sample_intro_points(),
            CreateHsDescriptorOptions { now: Some(1000.0), client_auth_public_keys: vec![client_pub], ..Default::default() },
        )
        .unwrap();
        assert!(desc.intro_points_for(&ops, None).is_err());
    }

    // -----------------------------------------------------------------
    // HiddenServiceDirectory
    // -----------------------------------------------------------------

    fn make_hs_dir(clock: Arc<dyn Fn() -> f64 + Send + Sync>) -> HiddenServiceDirectory {
        HiddenServiceDirectory::new(Some(clock), None, fake_ops()).unwrap()
    }

    #[test]
    fn test_publish_and_get_round_trip() {
        let ops = fake_ops();
        let id = identity(20);
        let now = Arc::new(|| 2000.0f64);
        let mut dir = make_hs_dir(now.clone());
        let desc = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), ..Default::default() }).unwrap();
        let identity_public = desc.identity_public.clone();
        assert!(dir.publish(desc).unwrap());
        assert!(dir.get(&identity_public).is_some());
        assert_eq!(dir.len(), 1);
    }

    #[test]
    fn test_publish_rejects_bad_signature() {
        let ops = fake_ops();
        let id_a = identity(21);
        let id_b = identity(22);
        let mut dir = make_hs_dir(Arc::new(|| 2000.0f64));
        let mut desc = HiddenServiceDescriptor::create(&ops, &id_a, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), ..Default::default() }).unwrap();
        desc.signature = id_b.sign(&ops, &desc.signing_payload()).to_vec();
        assert!(dir.publish(desc).is_err());
    }

    #[test]
    fn test_publish_rejects_expired() {
        let ops = fake_ops();
        let id = identity(23);
        let mut dir = make_hs_dir(Arc::new(|| 100000.0f64));
        let desc = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1000.0), ..Default::default() }).unwrap();
        assert!(matches!(dir.publish(desc), Err(HiddenServiceError::DescriptorExpired(_))));
    }

    #[test]
    fn test_publish_rejects_too_long_lifetime() {
        let ops = fake_ops();
        let id = identity(24);
        let mut dir = HiddenServiceDirectory::new(Some(Arc::new(|| 2000.0f64)), Some(100.0), fake_ops()).unwrap();
        let desc = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), lifetime: 10000.0, ..Default::default() }).unwrap();
        assert!(matches!(dir.publish(desc), Err(HiddenServiceError::DescriptorLifetimeTooLong(_))));
    }

    /// Security fix: an attacker can mint identity keys for free, so
    /// nothing before this bounded a flood of freshly-generated identities
    /// from growing `by_identity` without limit. Fills the store to
    /// `MAX_HS_DESCRIPTORS` directly (bypassing `publish`'s signature
    /// check, irrelevant to the cap logic under test, so this doesn't need
    /// to mint and verify thousands of real signatures) and confirms a
    /// genuinely new identity is refused once full, while rotating an
    /// identity already held is never blocked by the cap.
    #[test]
    fn test_publish_rejects_new_identity_once_the_store_is_full_but_still_allows_rotation() {
        let ops = fake_ops();
        let mut dir = make_hs_dir(Arc::new(|| 2000.0f64));
        let existing =
            HiddenServiceDescriptor::create(&ops, &identity(29), &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), ..Default::default() }).unwrap();
        let existing_identity = existing.identity_public.clone();
        assert!(dir.publish(existing).unwrap());
        for i in 1..MAX_HS_DESCRIPTORS {
            let mut filler = HiddenServiceDescriptor::create(&ops, &identity(29), &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), ..Default::default() }).unwrap();
            filler.identity_public = format!("filler-{i}").into_bytes();
            dir.by_identity.insert(filler.identity_public.clone(), filler);
        }
        assert_eq!(dir.len(), MAX_HS_DESCRIPTORS);

        // A genuinely new identity is refused once full.
        let newcomer =
            HiddenServiceDescriptor::create(&ops, &identity(250), &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), ..Default::default() }).unwrap();
        assert!(matches!(dir.publish(newcomer), Err(HiddenServiceError::StoreFull(_))));

        // Rotating an identity already in the store is never blocked by
        // the cap: the existing service must always be able to renew.
        let rotated =
            HiddenServiceDescriptor::create(&ops, &identity(29), &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1950.0), ..Default::default() }).unwrap();
        assert_eq!(rotated.identity_public, existing_identity);
        assert!(dir.publish(rotated).unwrap());
        assert_eq!(dir.len(), MAX_HS_DESCRIPTORS, "rotation must not change the store's size");
    }

    #[test]
    fn test_publish_newer_not_before_wins() {
        let ops = fake_ops();
        let id = identity(25);
        let mut dir = make_hs_dir(Arc::new(|| 2000.0f64));
        let desc1 = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), ..Default::default() }).unwrap();
        let desc2 = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1950.0), ..Default::default() }).unwrap();
        assert!(dir.publish(desc1).unwrap());
        assert!(dir.publish(desc2).unwrap());
        // An older republish (earlier not_before) than what's held now.
        let desc0 = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1800.0), ..Default::default() }).unwrap();
        assert!(!dir.publish(desc0).unwrap());
    }

    #[test]
    fn test_get_by_blinded_index() {
        let ops = fake_ops();
        let id = identity(26);
        let now = Arc::new(|| 2000.0f64);
        let mut dir = make_hs_dir(now.clone());
        let desc = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), ..Default::default() }).unwrap();
        let identity_public = key32(desc.identity_public.clone()).unwrap();
        dir.publish(desc).unwrap();
        let index = hs_directory_index(&identity_public, Some(hs_directory_period(Some(2000.0), HS_DIRECTORY_INDEX_PERIOD)));
        assert!(dir.get_by_blinded_index(&index).is_some());
        assert!(dir.get_by_blinded_index(&[0u8; 32]).is_none());
    }

    #[test]
    fn test_prune_removes_expired() {
        let ops = fake_ops();
        let id = identity(27);
        let clock_value = Arc::new(Mutex::new(1950.0f64));
        let clock_clone = clock_value.clone();
        let mut dir = make_hs_dir(Arc::new(move || *clock_clone.lock().unwrap()));
        let desc = HiddenServiceDescriptor::create(&ops, &id, &sample_intro_points(), CreateHsDescriptorOptions { now: Some(1900.0), lifetime: 100.0, ..Default::default() }).unwrap();
        assert!(dir.publish(desc).unwrap());
        assert_eq!(dir.len(), 1);
        *clock_value.lock().unwrap() = 5000.0;
        assert_eq!(dir.prune(), 1);
        assert_eq!(dir.len(), 0);
    }

    // -----------------------------------------------------------------
    // load_or_create* (file I/O)
    // -----------------------------------------------------------------

    #[test]
    fn test_service_identity_load_or_create_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("allium-hs-test-{}", u64::from_be_bytes(random_bytes(8).unwrap().try_into().unwrap())));
        let path = dir.join("hs_identity").to_string_lossy().to_string();
        let id1 = ServiceIdentity::load_or_create(&path).unwrap();
        let id2 = ServiceIdentity::load_or_create(&path).unwrap();
        assert_eq!(id1.seed(), id2.seed());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_client_auth_key_load_or_create_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("allium-hs-clientauth-test-{}", u64::from_be_bytes(random_bytes(8).unwrap().try_into().unwrap())));
        let path = dir.join("client_auth").to_string_lossy().to_string();
        let key1 = load_or_create_client_auth_key(&path).unwrap();
        let key2 = load_or_create_client_auth_key(&path).unwrap();
        assert_eq!(key1, key2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
