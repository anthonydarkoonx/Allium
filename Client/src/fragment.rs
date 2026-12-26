//! Cell fragmentation: split a byte stream into cells and reassemble it.
//!
//! The one-cell transport carries at most ~955 user-data bytes through a
//! 3-hop circuit, which caps every real stream at a single message. This
//! module breaks an arbitrary byte stream into fixed-size fragments and
//! puts it back together at the far end, layered *on top of* the
//! reliability primitives ([`crate::reliability`]): reordering is
//! delegated to a [`crate::reliability::ReassemblyBuffer`]-style consumer
//! (this module's own [`Reassembler`] plays that role for a byte stream
//! specifically); loss is a [`crate::reliability::SendWindow`] concern.
//!
//! Framing (big-endian):
//!
//! ```text
//! +-----------+-----------+--------+--------------+
//! | stream id | offset    | flags  | data         |
//! | 4         | 4         | 1      | variable     |
//! +-----------+-----------+--------+--------------+
//! ```
//!
//! * `stream_id` -- 32-bit, distinguishes concurrent streams on one circuit.
//! * `offset` -- byte offset of this fragment within the stream, doubling
//!   as the reordering key.
//! * `flags` -- bit 0 (FIN) marks the final fragment, so an empty final
//!   fragment still signals end-of-stream unambiguously.
//! * `data` -- the fragment's payload, at most `mtu` bytes.
//!
//! This module is deliberately independent of the onion layer and sockets,
//! so both a SOCKS5 CONNECT stream and a future UDP ASSOCIATE can use it,
//! and it is unit-testable without a network.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

/// Fixed size of the fragment header (stream id + offset + flags).
pub const HEADER_SIZE: usize = 4 + 4 + 1;

/// The FIN bit in the flags byte.
pub const FLAG_FIN: u8 = 0x01;

/// Default maximum data bytes per fragment.
///
/// Raised from 256 to 936 alongside the cell-size upgrade (see
/// `cell::PAYLOAD_SIZE`'s own doc comment): the 3-hop per-cell user-data
/// budget grew from 275 to 955 bytes (`sizes::user_data_budget_default`),
/// and this is kept exactly 10 bytes under that budget once
/// [`HEADER_SIZE`] is added -- the same fixed safety margin the original
/// 256 left under the old 275-byte budget (266 - 10 = 256; here,
/// 946 - 10 = 936), rather than a newly chosen ratio.
pub const DEFAULT_MTU: usize = 936;

/// One decoded fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    /// Which stream this belongs to.
    pub stream_id: u32,
    /// Byte offset within the reassembled stream.
    pub offset: u32,
    /// `true` on the final fragment.
    pub fin: bool,
    /// This fragment's payload bytes.
    pub data: Vec<u8>,
}

/// A fragment could not be encoded/decoded, or a reassembly invariant broke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentError(pub String);

impl std::fmt::Display for FragmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for FragmentError {}

/// Serialize a [`Fragment`] to wire bytes.
pub fn encode_fragment(fragment: &Fragment) -> Vec<u8> {
    let flags = if fragment.fin { FLAG_FIN } else { 0x00 };
    let mut out = Vec::with_capacity(HEADER_SIZE + fragment.data.len());
    out.extend_from_slice(&fragment.stream_id.to_be_bytes());
    out.extend_from_slice(&fragment.offset.to_be_bytes());
    out.push(flags);
    out.extend_from_slice(&fragment.data);
    out
}

/// Parse wire bytes into a [`Fragment`].
///
/// # Errors
/// Returns [`FragmentError`] if the buffer is shorter than the fixed header.
pub fn decode_fragment(data: &[u8]) -> Result<Fragment, FragmentError> {
    if data.len() < HEADER_SIZE {
        return Err(FragmentError(format!("fragment is {} bytes, minimum is {HEADER_SIZE}", data.len())));
    }
    let stream_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let offset = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let flags = data[8];
    Ok(Fragment { stream_id, offset, fin: flags & FLAG_FIN != 0, data: data[HEADER_SIZE..].to_vec() })
}

/// Splits a byte stream into fixed-size fragments.
pub struct Fragmenter {
    /// Maximum data bytes per fragment (exclusive of the 9-byte header).
    pub mtu: usize,
    /// The stream these fragments belong to.
    pub stream_id: u32,
}

impl Fragmenter {
    /// # Errors
    /// Returns [`FragmentError`] if `mtu` is zero.
    pub fn new(mtu: usize, stream_id: u32) -> Result<Self, FragmentError> {
        if mtu < 1 {
            return Err(FragmentError(format!("mtu must be at least 1, got {mtu}")));
        }
        Ok(Fragmenter { mtu, stream_id })
    }

    /// Split `data` into one or more fragments in order.
    ///
    /// An empty `data` yields a single FIN fragment (so an empty stream is
    /// still distinguishable from a stream that never started).
    pub fn fragment(&self, data: &[u8]) -> Vec<Fragment> {
        if data.is_empty() {
            return vec![Fragment { stream_id: self.stream_id, offset: 0, fin: true, data: Vec::new() }];
        }
        let mut fragments = Vec::new();
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + self.mtu).min(data.len());
            fragments.push(Fragment { stream_id: self.stream_id, offset: offset as u32, fin: false, data: data[offset..end].to_vec() });
            offset = end;
        }
        if let Some(last) = fragments.last_mut() {
            last.fin = true;
        }
        fragments
    }
}

/// Reassembles fragments from one stream into the original byte stream.
///
/// Out-of-order fragments are held until the gap before them is filled (the
/// offset is the ordering key). Duplicate offsets are dropped. The stream
/// is complete once the FIN fragment has been delivered in order.
pub struct Reassembler {
    /// The stream this reassembler is bound to.
    pub stream_id: u32,
    /// Bounds memory if a gap is never filled before FIN.
    pub max_pending: usize,
    chunks: BTreeMap<u32, Vec<u8>>,
    /// Sum of the lengths of everything in `chunks`, kept in step by `push`.
    pending_bytes: usize,
    next: u32,
    size: u32,
    seen_fin: bool,
    finished: bool,
}

impl Reassembler {
    pub fn new(stream_id: u32, max_pending: usize) -> Self {
        Reassembler { stream_id, max_pending, chunks: BTreeMap::new(), pending_bytes: 0, next: 0, size: 0, seen_fin: false, finished: false }
    }

    /// The stream's total length once FIN is seen; `0` before then.
    pub fn size(&self) -> u32 {
        self.size
    }

    /// `true` once the FIN fragment has been delivered in order.
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// Offset of the next in-order byte this reassembler is waiting for. A
    /// fragment at exactly this offset is consumed at once, never buffered.
    pub fn expected_offset(&self) -> u32 {
        self.next
    }

    /// Data bytes currently held out of order, waiting on an earlier gap.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Fragments currently held out of order.
    pub fn pending_chunks(&self) -> usize {
        self.chunks.len()
    }

    /// Feed one fragment; return the newly contiguous bytes (maybe empty).
    ///
    /// The caller concatenates each non-empty return until [`Self::finished`]
    /// is `true`. A duplicate or already-consumed fragment returns an empty
    /// vector.
    ///
    /// # Errors
    /// Returns [`FragmentError`] if the fragment is for a different stream.
    pub fn push(&mut self, fragment: &Fragment) -> Result<Vec<u8>, FragmentError> {
        if fragment.stream_id != self.stream_id {
            return Err(FragmentError(format!(
                "fragment stream {} does not match reassembler stream {}",
                fragment.stream_id, self.stream_id
            )));
        }

        if fragment.fin {
            self.seen_fin = true;
            // `offset` is attacker-controlled (straight off the wire, no
            // range check before this point): a plain `+` here overflows
            // for an offset near `u32::MAX`, panicking in a debug build
            // and, worse, silently wrapping to a small value in release
            // (this crate has no `overflow-checks` override, so release
            // uses Rust's default wrapping behavior). A wrapped-to-tiny
            // `size` would purge almost every pending chunk as "stray"
            // below and let `finished()` go true before all real data
            // arrived -- a silently truncated stream, not an error.
            // Saturating instead: at worst the stream never appears
            // complete from this fragment alone (a safe stall/timeout),
            // never silent corruption.
            self.size = fragment.offset.saturating_add(fragment.data.len() as u32);
            // Every real fragment's offset is strictly less than the
            // stream's total size, so anything already parked at or past
            // it cannot belong to this stream -- it was stray (or
            // attacker-supplied) data received before the true size was
            // knowable. `finished` requires the pending map to be empty,
            // so leaving such an entry behind would block completion
            // forever even once every real fragment has arrived; purge it
            // now that the size is known.
            let stray: Vec<u32> = self.chunks.range(self.size..).map(|(&k, _)| k).collect();
            for off in stray {
                if let Some(chunk) = self.chunks.remove(&off) {
                    self.pending_bytes -= chunk.len();
                }
            }
        }

        // Record the fragment if it is ahead of (or at) the next expected
        // offset, has not already been seen, and -- once the stream's size
        // is known -- actually fits inside it. Storing an out-of-range
        // offset would otherwise sit in `chunks` forever, since nothing
        // legitimate will ever arrive to occupy that slot; see the
        // FIN-purge above for the symmetric case where such a fragment
        // arrived first.
        if fragment.offset < self.next || self.chunks.contains_key(&fragment.offset) {
            // duplicate or already consumed
        } else if self.seen_fin && fragment.offset >= self.size {
            // out of range: cannot belong to this stream
        } else {
            self.pending_bytes += fragment.data.len();
            self.chunks.insert(fragment.offset, fragment.data.clone());
        }

        // Consume every chunk that is now contiguous *before* enforcing
        // the memory bound below: a chunk about to be popped here is
        // never a candidate for eviction, it is simply no longer pending.
        let mut out = Vec::new();
        while let Some(chunk) = self.chunks.remove(&self.next) {
            // `wrapping_add` was strictly worse than the `saturating_add`
            // already used for
            // `size` above, for the same overflow-source (an
            // attacker-controlled offset near `u32::MAX`): wrapping `next`
            // back to a small value would make a later, genuinely
            // low-offset chunk falsely look contiguous and get spliced
            // into `out` out of order -- silent data corruption, not just
            // a stall. Saturating instead only ever stalls, matching
            // `size`'s own fix and its rationale above.
            self.next = self.next.saturating_add(chunk.len() as u32);
            self.pending_bytes -= chunk.len();
            out.extend_from_slice(&chunk);
        }

        // Bound memory: if we are still holding too many un-reassembled
        // chunks after the consumption above, there is a gap that will
        // not be filled soon; drop one rather than grow without bound.
        // Evict the chunk *farthest* from `next`, not the closest: the
        // chunks nearest `next` are exactly the ones that let reassembly
        // progress once the gap ahead of them fills, so discarding the
        // nearest would reliably throw away the data a soon-to-be-filled
        // gap was about to need, silently stalling the stream forever
        // with no signal to the caller. The farthest offset is the least
        // likely to be needed soon and the most likely to be spurious.
        if self.chunks.len() > self.max_pending {
            if let Some((_, chunk)) = self.chunks.pop_last() {
                self.pending_bytes -= chunk.len();
            }
        }

        if self.seen_fin && self.next >= self.size && self.chunks.is_empty() {
            self.finished = true;
        }
        Ok(out)
    }
}

/// Memory charged for one buffered fragment on top of its data bytes: the
/// map entry and the allocation that hold it. Without this, a sender could
/// fill a table with thousands of empty or one-byte fragments that cost
/// real memory while counting as almost nothing.
pub const CHUNK_OVERHEAD: usize = 64;

/// Bounds for a [`ReassemblyTable`]. "Cost" is the data bytes held out of
/// order plus [`CHUNK_OVERHEAD`] per held fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReassemblyLimits {
    /// Most streams tracked at once. A fragment for a new stream beyond
    /// this is dropped; a tracked stream is never evicted to make room.
    pub max_streams: usize,
    /// Most out-of-order fragments one stream may hold (see
    /// [`Reassembler::max_pending`]).
    pub max_chunks_per_stream: usize,
    /// Most cost one stream may hold out of order.
    pub max_stream_cost: usize,
    /// Most cost held out of order across every stream in the table.
    pub max_total_cost: usize,
}

/// What [`ReassemblyTable::push`] did with a fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reassembled {
    /// The fragment was taken. `bytes` is the newly contiguous data (empty
    /// if it was buffered or was a duplicate); `finished` is whether the
    /// stream is now complete.
    Data { bytes: Vec<u8>, finished: bool },
    /// The fragment was dropped by a bound and changed nothing. The sender
    /// has not been told it arrived, so a real one is retransmitted.
    Dropped,
}

/// Reassembly state for many streams whose ids the *sender* chooses, held
/// to a fixed memory budget.
///
/// A peer that picks the stream ids (an exit, on a client's return path)
/// can invent as many as it likes and send each one fragments that skip
/// offset 0, so nothing ever drains. Counting streams and fragments alone
/// still allowed gigabytes: 1,024 streams of 4,096 fragments of about a
/// kilobyte each. This table also counts bytes, per stream and in total,
/// and drops a fragment that would exceed either. Only fragments that
/// would be *buffered* are charged: one that arrives in order is consumed
/// at once and costs nothing.
pub struct ReassemblyTable<K> {
    limits: ReassemblyLimits,
    map: HashMap<K, Reassembler>,
    /// Sum of [`Self::cost_of`] over `map`; kept in step by `push`/`remove`.
    cost_total: usize,
}

impl<K: Eq + Hash + Clone> ReassemblyTable<K> {
    pub fn new(limits: ReassemblyLimits) -> Self {
        ReassemblyTable { limits, map: HashMap::new(), cost_total: 0 }
    }

    fn cost_of(r: &Reassembler) -> usize {
        r.pending_bytes() + r.pending_chunks() * CHUNK_OVERHEAD
    }

    /// Feed one fragment for `key`'s stream, creating its reassembler on
    /// first use. See [`Reassembled`].
    pub fn push(&mut self, key: &K, fragment: &Fragment) -> Reassembled {
        let (held, expected) = match self.map.get(key) {
            Some(r) => (Self::cost_of(r), r.expected_offset()),
            None => {
                if self.map.len() >= self.limits.max_streams {
                    return Reassembled::Dropped;
                }
                (0, 0)
            }
        };
        // Anything not at the expected offset is either buffered or (if it
        // is old or a duplicate) ignored; charge it as if buffered.
        if fragment.offset != expected {
            let cost = fragment.data.len() + CHUNK_OVERHEAD;
            if held + cost > self.limits.max_stream_cost || self.cost_total + cost > self.limits.max_total_cost {
                return Reassembled::Dropped;
            }
        }
        let max_chunks = self.limits.max_chunks_per_stream;
        let reassembler = self.map.entry(key.clone()).or_insert_with(|| Reassembler::new(fragment.stream_id, max_chunks));
        let Ok(bytes) = reassembler.push(fragment) else {
            // Only possible if the caller files two stream ids under one key.
            return Reassembled::Dropped;
        };
        let finished = reassembler.finished();
        self.cost_total = self.cost_total - held + Self::cost_of(reassembler);
        Reassembled::Data { bytes, finished }
    }

    /// Forget `key`'s stream and release what it held. Returns whether it
    /// was being tracked.
    pub fn remove(&mut self, key: &K) -> bool {
        match self.map.remove(key) {
            Some(r) => {
                self.cost_total -= Self::cost_of(&r);
                true
            }
            None => false,
        }
    }

    /// Streams currently tracked.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Cost currently held out of order across every stream.
    pub fn buffered_cost(&self) -> usize {
        self.cost_total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trips() {
        let f = Fragment { stream_id: 7, offset: 42, fin: true, data: b"hello".to_vec() };
        let bytes = encode_fragment(&f);
        assert_eq!(bytes.len(), HEADER_SIZE + 5);
        let decoded = decode_fragment(&bytes).unwrap();
        assert_eq!(decoded, f);
    }

    #[test]
    fn decode_too_short_is_rejected() {
        let err = decode_fragment(&[0u8; HEADER_SIZE - 1]).unwrap_err();
        assert!(err.0.contains("minimum"));
    }

    #[test]
    fn fragmenter_splits_and_marks_last_fin() {
        let f = Fragmenter::new(4, 1).unwrap();
        let parts = f.fragment(b"abcdefghij");
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].data, b"abcd");
        assert_eq!(parts[1].data, b"efgh");
        assert_eq!(parts[2].data, b"ij");
        assert!(!parts[0].fin);
        assert!(!parts[1].fin);
        assert!(parts[2].fin);
        assert_eq!(parts[0].offset, 0);
        assert_eq!(parts[1].offset, 4);
        assert_eq!(parts[2].offset, 8);
    }

    #[test]
    fn fragmenter_empty_data_yields_single_fin_fragment() {
        let f = Fragmenter::new(4, 9).unwrap();
        let parts = f.fragment(b"");
        assert_eq!(parts, vec![Fragment { stream_id: 9, offset: 0, fin: true, data: Vec::new() }]);
    }

    #[test]
    fn fragmenter_rejects_zero_mtu() {
        assert!(Fragmenter::new(0, 0).is_err());
    }

    #[test]
    fn reassembler_in_order_round_trip() {
        let mut r = Reassembler::new(0, 4096);
        let mut out = Vec::new();
        out.extend(r.push(&Fragment { stream_id: 0, offset: 0, fin: false, data: b"abcd".to_vec() }).unwrap());
        out.extend(r.push(&Fragment { stream_id: 0, offset: 4, fin: true, data: b"ef".to_vec() }).unwrap());
        assert_eq!(out, b"abcdef");
        assert!(r.finished());
        assert_eq!(r.size(), 6);
    }

    #[test]
    fn reassembler_out_of_order_fills_gap() {
        let mut r = Reassembler::new(0, 4096);
        let out1 = r.push(&Fragment { stream_id: 0, offset: 4, fin: true, data: b"ef".to_vec() }).unwrap();
        assert!(out1.is_empty());
        assert!(!r.finished());
        let out2 = r.push(&Fragment { stream_id: 0, offset: 0, fin: false, data: b"abcd".to_vec() }).unwrap();
        assert_eq!(out2, b"abcdef");
        assert!(r.finished());
    }

    #[test]
    fn reassembler_wrong_stream_is_rejected() {
        let mut r = Reassembler::new(0, 4096);
        let err = r.push(&Fragment { stream_id: 1, offset: 0, fin: true, data: Vec::new() }).unwrap_err();
        assert!(err.0.contains("does not match"));
    }

    #[test]
    fn reassembler_duplicate_offset_yields_nothing() {
        let mut r = Reassembler::new(0, 4096);
        r.push(&Fragment { stream_id: 0, offset: 4, fin: false, data: b"ef".to_vec() }).unwrap();
        let out = r.push(&Fragment { stream_id: 0, offset: 4, fin: false, data: b"ZZ".to_vec() }).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn reassembler_purges_stray_chunks_past_fin_size() {
        let mut r = Reassembler::new(0, 4096);
        // A chunk beyond the eventual FIN-declared size arrives first.
        r.push(&Fragment { stream_id: 0, offset: 100, fin: false, data: b"stray".to_vec() }).unwrap();
        // FIN declares the stream is only 6 bytes long.
        let out1 = r.push(&Fragment { stream_id: 0, offset: 4, fin: true, data: b"ef".to_vec() }).unwrap();
        assert!(out1.is_empty());
        let out2 = r.push(&Fragment { stream_id: 0, offset: 0, fin: false, data: b"abcd".to_vec() }).unwrap();
        assert_eq!(out2, b"abcdef");
        assert!(r.finished());
    }

    /// A FIN fragment whose `offset` is near `u32::MAX` must not panic
    /// (debug) or silently wrap `size` to a small value (release, this
    /// crate's actual deployment target -- no `overflow-checks` override).
    /// `offset` is attacker-controlled (decoded straight off the wire), so
    /// this is reachable by either endpoint of a stream.
    #[test]
    fn reassembler_fin_near_u32_max_offset_does_not_overflow() {
        let mut r = Reassembler::new(0, 4096);
        let out = r.push(&Fragment { stream_id: 0, offset: u32::MAX - 1, fin: true, data: vec![0u8; 4] }).unwrap();
        assert!(out.is_empty(), "far ahead of `next`, so nothing is contiguous yet");
        // Saturates instead of wrapping: the declared size is clamped to
        // u32::MAX, not wrapped around to something tiny like 2.
        assert_eq!(r.size(), u32::MAX);
        assert!(!r.finished(), "declaring a huge size must not itself mark the stream finished");
    }

    /// The stray-chunk purge (`reassembler_purges_stray_chunks_past_fin_size`
    /// above) must still behave sanely when `size` saturates: nothing
    /// legitimate sits at/past `u32::MAX`, so nothing should be purged, and
    /// a normal in-order prefix still delivers as data arrives.
    #[test]
    fn reassembler_fin_near_u32_max_offset_still_reassembles_prefix() {
        let mut r = Reassembler::new(0, 4096);
        r.push(&Fragment { stream_id: 0, offset: u32::MAX - 1, fin: true, data: vec![0u8; 4] }).unwrap();
        let out = r.push(&Fragment { stream_id: 0, offset: 0, fin: false, data: b"abcd".to_vec() }).unwrap();
        assert_eq!(out, b"abcd");
        assert!(!r.finished(), "the real end-of-stream chunk is still effectively unreachable at this size");
    }

    /// Consuming a contiguous chunk whose end offset would overflow `u32`
    /// must saturate `next` at `u32::MAX`, not wrap it back to a small
    /// value. A wrap would make a later, genuinely
    /// low-offset chunk falsely look contiguous with `next` and get spliced
    /// into `out` out of order -- this proves that cannot happen.
    #[test]
    fn reassembler_consuming_chunk_near_u32_max_does_not_wrap_next() {
        let mut r = Reassembler::new(0, 4096);
        // Directly place `next` near `u32::MAX`, as if it had already
        // legitimately reassembled that much of the stream -- a real
        // 4-billion-byte stream is impractical to construct in a test, but
        // the overflow behavior being tested only depends on `next`'s
        // value at the moment a contiguous chunk is consumed, not on how
        // it got there.
        r.next = u32::MAX - 3;
        // Lands exactly at `next`, so it is consumed immediately; its
        // length pushes the new `next` past `u32::MAX`.
        let out = r.push(&Fragment { stream_id: 0, offset: u32::MAX - 3, fin: false, data: vec![0u8; 8] }).unwrap();
        assert_eq!(out.len(), 8, "the chunk starting at `next` must still be consumed");
        assert_eq!(r.next, u32::MAX, "next must saturate, not wrap");

        // A low-offset chunk arriving afterward must not be treated as
        // contiguous just because a wrapped `next` would have landed there.
        let out2 = r.push(&Fragment { stream_id: 0, offset: 2, fin: false, data: b"ZZ".to_vec() }).unwrap();
        assert!(out2.is_empty(), "next is saturated at u32::MAX, so an offset-2 chunk is not contiguous and must stay pending");
    }

    #[test]
    fn reassembler_evicts_farthest_chunk_when_over_capacity() {
        let mut r = Reassembler::new(0, 2);
        r.push(&Fragment { stream_id: 0, offset: 10, fin: false, data: b"a".to_vec() }).unwrap();
        r.push(&Fragment { stream_id: 0, offset: 20, fin: false, data: b"b".to_vec() }).unwrap();
        // Over capacity (3 > 2): the farthest (30) must be evicted, not 10.
        r.push(&Fragment { stream_id: 0, offset: 30, fin: false, data: b"c".to_vec() }).unwrap();
        assert!(r.chunks.contains_key(&10));
        assert!(r.chunks.contains_key(&20));
        assert!(!r.chunks.contains_key(&30));
    }

    #[test]
    fn reassembler_pending_bytes_tracks_every_way_a_chunk_leaves() {
        let frag = |offset: u32, fin: bool, data: &[u8]| Fragment { stream_id: 0, offset, fin, data: data.to_vec() };
        let check = |r: &Reassembler| assert_eq!(r.pending_bytes(), r.chunks.values().map(Vec::len).sum::<usize>());

        // buffered, then consumed once the gap fills
        let mut r = Reassembler::new(0, 4096);
        r.push(&frag(3, false, b"def")).unwrap();
        r.push(&frag(6, false, b"gh")).unwrap();
        assert_eq!((r.pending_bytes(), r.pending_chunks(), r.expected_offset()), (5, 2, 0));
        assert_eq!(r.push(&frag(0, false, b"abc")).unwrap(), b"abcdefgh");
        assert_eq!((r.pending_bytes(), r.pending_chunks(), r.expected_offset()), (0, 0, 8));

        // a duplicate offset is not counted twice
        r.push(&frag(20, false, b"xy")).unwrap();
        r.push(&frag(20, false, b"xy")).unwrap();
        assert_eq!(r.pending_bytes(), 2);
        check(&r);

        // purged as stray when FIN reveals the stream is shorter
        r.push(&frag(8, true, b"!")).unwrap();
        assert_eq!((r.pending_bytes(), r.pending_chunks()), (0, 0));
        assert!(r.finished());

        // evicted for being over the chunk cap
        let mut r = Reassembler::new(0, 2);
        for offset in [10, 20, 30] {
            r.push(&frag(offset, false, b"zzzz")).unwrap();
        }
        assert_eq!((r.pending_bytes(), r.pending_chunks()), (8, 2));
        check(&r);
    }

    // -- ReassemblyTable: sender-chosen stream ids under a memory budget --

    fn limits() -> ReassemblyLimits {
        ReassemblyLimits { max_streams: 4, max_chunks_per_stream: 4096, max_stream_cost: 1000, max_total_cost: 2500 }
    }

    fn part(stream_id: u32, offset: u32, fin: bool, data: &[u8]) -> Fragment {
        Fragment { stream_id, offset, fin, data: data.to_vec() }
    }

    fn taken(bytes: &[u8], finished: bool) -> Reassembled {
        Reassembled::Data { bytes: bytes.to_vec(), finished }
    }

    #[test]
    fn table_reassembles_streams_independently_and_frees_what_it_held() {
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(limits());
        assert_eq!(t.push(&1, &part(1, 2, true, b"cd")), taken(b"", false));
        assert_eq!(t.push(&2, &part(2, 0, false, b"xy")), taken(b"xy", false));
        assert_eq!(t.buffered_cost(), 2 + CHUNK_OVERHEAD, "only stream 1's out-of-order fragment is charged");
        assert_eq!(t.push(&1, &part(1, 0, false, b"ab")), taken(b"abcd", true));
        assert_eq!(t.buffered_cost(), 0);
        assert_eq!(t.len(), 2);
        assert!(t.remove(&1));
        assert!(!t.remove(&1));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn table_in_order_data_is_never_charged_or_refused() {
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(limits());
        let block = vec![7u8; 900];
        let mut offset = 0u32;
        for _ in 0..50 {
            // 45,000 bytes through a stream whose out-of-order budget is 1,000
            assert_eq!(t.push(&1, &part(1, offset, false, &block)), taken(&block, false));
            offset += 900;
        }
        assert_eq!(t.buffered_cost(), 0);
    }

    #[test]
    fn table_holds_one_stream_to_its_own_budget() {
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(limits());
        let block = vec![1u8; 300];
        let outcomes: Vec<bool> = (1..=10u32).map(|i| t.push(&1, &part(1, i * 1000, false, &block)) != Reassembled::Dropped).collect();
        // each costs 364; two fit in 1,000, the third would not
        assert_eq!(outcomes, [true, true, false, false, false, false, false, false, false, false]);
        assert_eq!(t.buffered_cost(), 2 * (300 + CHUNK_OVERHEAD));
        // the stream still works: the head arrives and everything held drains
        let head = vec![2u8; 1000];
        match t.push(&1, &part(1, 0, false, &head)) {
            Reassembled::Data { bytes, finished: false } => assert_eq!(bytes.len(), 1300),
            other => panic!("{other:?}"),
        }
        assert_eq!(t.buffered_cost(), 300 + CHUNK_OVERHEAD, "the chunk at 2000 is still waiting for 1300..2000");
    }

    #[test]
    fn table_holds_all_streams_together_to_the_total_budget() {
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(limits());
        let block = vec![1u8; 300];
        let mut accepted = 0;
        for stream in 1..=4u32 {
            for i in 1..=2u32 {
                if t.push(&stream, &part(stream, i * 1000, false, &block)) != Reassembled::Dropped {
                    accepted += 1;
                }
            }
        }
        // 8 fragments of cost 364 were offered (2,912); only 6 fit in 2,500
        assert_eq!(accepted, 6);
        assert!(t.buffered_cost() <= 2500);
        // freeing one stream makes room again
        assert!(t.remove(&1));
        assert_ne!(t.push(&4, &part(4, 2000, false, &block)), Reassembled::Dropped);
    }

    #[test]
    fn table_charges_empty_and_tiny_fragments_their_overhead() {
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(limits());
        let mut accepted = 0;
        for i in 1..=5000u32 {
            if t.push(&1, &part(1, i * 10, false, b"")) != Reassembled::Dropped {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 1000 / CHUNK_OVERHEAD, "empty fragments are bounded by their overhead, not free");
    }

    #[test]
    fn table_refuses_new_streams_when_full_without_evicting_a_tracked_one() {
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(limits());
        for stream in 1..=4u32 {
            assert_ne!(t.push(&stream, &part(stream, 5, false, b"x")), Reassembled::Dropped);
        }
        assert_eq!(t.push(&5, &part(5, 0, false, b"x")), Reassembled::Dropped);
        assert_eq!(t.len(), 4);
        // every tracked stream kept its position
        for stream in 1..=4u32 {
            assert_eq!(t.push(&stream, &part(stream, 0, false, b"01234")), taken(b"01234x", false));
        }
    }

    #[test]
    fn table_a_dropped_fragment_for_an_unknown_stream_leaves_no_entry() {
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(ReassemblyLimits { max_stream_cost: 100, ..limits() });
        assert_eq!(t.push(&9, &part(9, 50, false, &[0u8; 200])), Reassembled::Dropped);
        assert!(t.is_empty());
        assert_eq!(t.buffered_cost(), 0);
    }

    #[test]
    fn table_cost_stays_in_step_with_what_is_actually_held() {
        // Random-ish traffic over a few streams: after every push the running
        // total must equal a fresh sum, and never exceed the budget.
        let mut t: ReassemblyTable<u32> = ReassemblyTable::new(limits());
        let mut seed: u32 = 0x1234_5678;
        let mut next = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed >> 8
        };
        // Far fewer rounds under Miri (CI runs this module there), which is
        // slow; the full run happens in the ordinary test job.
        let rounds = if cfg!(miri) { 500 } else { 20_000 };
        for _ in 0..rounds {
            let stream = next() % 4;
            let offset = (next() % 40) * 50;
            let len = (next() % 120) as usize;
            let fin = next() % 97 == 0;
            t.push(&stream, &part(stream, offset, fin, &vec![0u8; len]));
            let fresh: usize = t.map.values().map(ReassemblyTable::<u32>::cost_of).sum();
            assert_eq!(t.buffered_cost(), fresh);
            assert!(fresh <= 2500);
            for r in t.map.values() {
                assert!(ReassemblyTable::<u32>::cost_of(r) <= 1000);
            }
            if next() % 500 == 0 {
                t.remove(&stream);
            }
        }
    }
}

#[cfg(test)]
mod python_cross_check {
    use super::*;

    #[test]
    fn encode_fragment_matches_python() {
        // python3 -c "
        //   import allium.fragment as fr
        //   f = fr.Fragment(stream_id=0x01020304, offset=0x05060708, fin=True, data=b'hi')
        //   print(fr.encode_fragment(f).hex())
        // "
        let f = Fragment { stream_id: 0x0102_0304, offset: 0x0506_0708, fin: true, data: b"hi".to_vec() };
        let bytes = encode_fragment(&f);
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "0102030405060708016869");
    }
}
