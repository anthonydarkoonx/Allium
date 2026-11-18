//! Dependency-free fuzz test for every wire decoder that parses untrusted network bytes.
//!
//! Property: a decoder must return `Ok`/`Err` for ANY input and never panic, overflow, or
//! allocate unboundedly. Inputs are (a) pure random bytes, (b) random bytes behind each
//! protocol magic + message-type byte so parsing reaches past the header, and (c) bit-flip,
//! truncate and extend mutations of those. Deterministic (fixed seed) so failures reproduce;
//! raise ITERS with `ALLIUM_FUZZ_ITERS=1000000 cargo test --release --test fuzz_decoders`.
//! (Uses no new crates, so it stays inside the vendored-dependency policy. Not coverage-guided:
//! `cargo fuzz` would find deeper bugs but needs crates outside `vendor/`.)

use allium::{cell, dirwire, fragment, handshake, hswire, layer, socks};
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
    fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
}

fn run_all(data: &[u8]) {
    let _ = cell::Cell::unpack(data, true);
    let _ = cell::Cell::unpack(data, false);
    let _ = cell::Cell::from_bytes(data, true);
    let _ = fragment::decode_fragment(data);
    let _ = layer::LayerHeader::unpack(data);
    let _ = layer::decode_ack(data);
    let _ = dirwire::decode_descriptor(data);
    let _ = dirwire::decode_publish_request(data);
    let _ = dirwire::decode_publish_reply(data);
    let _ = dirwire::decode_fetch_request(data);
    let _ = dirwire::decode_fetch_reply(data);
    let _ = dirwire::decode_hs_descriptor(data);
    let _ = dirwire::decode_hs_publish_request(data);
    let _ = dirwire::decode_hs_publish_reply(data);
    let _ = dirwire::decode_hs_fetch_request(data);
    let _ = dirwire::decode_hs_fetch_reply(data);
    let _ = dirwire::decode_blinded_descriptor(data);
    let _ = dirwire::decode_hs3_publish_request(data);
    let _ = dirwire::decode_hs3_publish_reply(data);
    let _ = dirwire::decode_hs3_fetch_request(data);
    let _ = dirwire::decode_hs3_fetch_reply(data);
    let _ = hswire::decode_establish_intro(data);
    let _ = hswire::decode_establish_intro_reply(data);
    let _ = hswire::decode_introduce1(data);
    let _ = hswire::decode_introduce_ack(data);
    let _ = hswire::decode_introduce2(data);
    let _ = hswire::decode_rendezvous_request(data);
    let _ = hswire::decode_rendezvous_join(data);
    let _ = hswire::decode_rendezvous_joined(data);
    let _ = hswire::decode_rendezvous_data(data);
    let _ = socks::unpack_addr(data);
    let _ = socks::decode_request(data);
    let _ = socks::decode_reply(data);
    let _ = socks::unpack_ipv4(data);
    let _ = socks::decode_datagram_request(data);
    let _ = socks::decode_datagram_reply(data);
    let _ = handshake::CreateBody::unpack(data);
    let _ = handshake::CreatedBody::unpack(data);
    let _ = handshake::ChallengeBody::unpack(data);
    let _ = allium::consensus::decode_vote_request(data);
    let _ = allium::consensus::decode_vote(data, allium::consensus::Trusted::AllowAnySigner, 1000.0, |_, _, _| true);
}

#[test]
fn decoders_never_panic_on_untrusted_bytes() {
    let iters: usize = std::env::var("ALLIUM_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let mut rng = Rng(0x9E3779B97F4A7C15);
    let magics: [&[u8]; 5] = [dirwire::DIR_MAGIC, hswire::HS_MAGIC, socks::MAGIC, socks::DATAGRAM_MAGIC, b""];
    // Silence the default panic message spam; we report the offending input ourselves.
    std::panic::set_hook(Box::new(|_| {}));
    let mut failures: Vec<Vec<u8>> = Vec::new();
    for i in 0..iters {
        let mut data = match i % 4 {
            0 => { let n = rng.below(1300); rng.bytes(n) }
            1 => {
                let m = magics[rng.below(magics.len())];
                let mut d = m.to_vec();
                d.push(rng.below(16) as u8);
                let n = rng.below(600); d.extend(rng.bytes(n)); d
            }
            2 => { let n = [0, 1, 4, 5, 8, 31, 32, 33, 64, 1191, 1192, 1193][rng.below(12)]; rng.bytes(n) }
            _ => { let n = rng.below(80); vec![0xFF; n] }
        };
        // mutate
        for _ in 0..rng.below(4) {
            if data.is_empty() { break; }
            match rng.below(3) {
                0 => { let p = rng.below(data.len()); data[p] ^= 1 << rng.below(8); }
                1 => { let p = rng.below(data.len()); data.truncate(p); }
                _ => { let n = rng.below(64); data.extend(rng.bytes(n)); }
            }
        }
        if catch_unwind(AssertUnwindSafe(|| run_all(&data))).is_err() {
            failures.push(data);
            if failures.len() >= 5 { break; }
        }
    }
    let _ = std::panic::take_hook();
    assert!(failures.is_empty(), "decoder panicked on {} input(s); first (hex): {}",
        failures.len(), failures[0].iter().map(|b| format!("{b:02x}")).collect::<String>());
}
