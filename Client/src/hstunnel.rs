//! Reliable, ordered delivery of session frames between a client and a
//! hidden service, over a rendezvous tunnel that loses and reorders cells.
//!
//! Every data frame fits in one cell, carries a sequence number inside the
//! end-to-end encryption, and is kept by its sender until the other side
//! acknowledges it. Relays see only opaque `RENDEZVOUS_DATA` messages.
//!
//! [`Tunnel`] has no socket, thread or clock of its own: the caller passes
//! the time in, transmits whatever messages come back, and then asks
//! [`Tunnel::take_ack`] for an acknowledgement. An acknowledgement is built
//! only when it is about to be sent, so one covers everything that arrived
//! since the last, however slowly they can be sent.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::congestion::{CongestionController, RttEstimator};
use crate::hiddenservice::{HiddenServiceError, HsSession, OpenedFrame};
use crate::hswire::{decode_rendezvous_data, encode_rendezvous_data};

/// The most application bytes in one frame: small enough that the message
/// stays in one cell on the longest (four-hop) circuit.
pub const MAX_CHUNK: usize = 800;
/// How far past the oldest unacknowledged frame the sender may go. Also the
/// width of the selective-acknowledgement bitmap.
const WINDOW: u64 = 128;
/// In-order frames held for an application that has not taken them yet.
const MAX_READY: usize = 256;
/// Acknowledge after this many frames, or after [`ACK_DELAY`].
const ACK_EVERY: u32 = 2;
const ACK_DELAY: Duration = Duration::from_millis(25);
/// Selective acknowledgements above a frame before it is taken as lost.
const REORDER_THRESHOLD: usize = 3;
const MAX_BACKOFF: Duration = Duration::from_secs(4);
/// The tunnel is dead if frames are outstanding and nothing has been heard
/// from the other side for this long.
const DEAD_AFTER: Duration = Duration::from_secs(60);

struct Outstanding {
    message: Vec<u8>,
    sent_at: Instant,
    transmissions: u32,
    /// The peer holds it, but has not yet delivered everything before it.
    sacked: bool,
}

/// What the application gets, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    Data(Vec<u8>),
    /// The peer's authenticated end-of-stream. Nothing follows it.
    Close,
}

/// One end of a reliable hidden-service tunnel.
pub struct Tunnel {
    session: HsSession,
    congestion: CongestionController,
    rtt: RttEstimator,
    // sending
    unacked: BTreeMap<u64, Outstanding>,
    next_seq: u64,
    /// Everything below this the peer has delivered.
    peer_next: u64,
    /// Losses of frames below this belong to a loss already reacted to.
    recover: u64,
    last_heard: Instant,
    /// Whether anything from the peer has ever authenticated.
    heard: bool,
    close_sent: bool,
    // receiving
    expected: u64,
    held: BTreeMap<u64, Delivery>,
    ready: VecDeque<Delivery>,
    peer_closed: bool,
    unacknowledged: u32,
    ack_at: Option<Instant>,
    ack_due: bool,
}

impl Tunnel {
    pub fn new(session: HsSession, now: Instant) -> Tunnel {
        Tunnel {
            session,
            congestion: CongestionController::new(4, 2, WINDOW as u32, 1, 0.5).expect("constants are valid"),
            rtt: RttEstimator::new(0.125, 0.25, 0.2, 4.0, 1.0).expect("constants are valid"),
            unacked: BTreeMap::new(),
            next_seq: 0,
            peer_next: 0,
            recover: 0,
            last_heard: now,
            heard: false,
            close_sent: false,
            expected: 0,
            held: BTreeMap::new(),
            ready: VecDeque::new(),
            peer_closed: false,
            unacknowledged: 0,
            ack_at: None,
            ack_due: false,
        }
    }

    fn in_flight(&self) -> usize {
        self.unacked.values().filter(|o| !o.sacked).count()
    }

    /// Whether [`Self::send_data`] may be called now.
    pub fn can_send(&self) -> bool {
        !self.close_sent && self.next_seq - self.peer_next < WINDOW && self.in_flight() < self.congestion.cwnd as usize
    }

    /// Whether everything this side sent has been delivered.
    pub fn all_acknowledged(&self) -> bool {
        self.unacked.is_empty()
    }

    /// Whether the peer's end-of-stream has been reached in order.
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    fn track(&mut self, sealed: Vec<u8>, now: Instant) -> Result<Vec<u8>, HiddenServiceError> {
        let message = encode_rendezvous_data(&sealed).map_err(|e| HiddenServiceError::Other(e.to_string()))?;
        if self.unacked.is_empty() {
            self.last_heard = now;
        }
        self.unacked.insert(self.next_seq, Outstanding { message: message.clone(), sent_at: now, transmissions: 1, sacked: false });
        self.next_seq += 1;
        Ok(message)
    }

    /// Seal at most [`MAX_CHUNK`] bytes and return the message to transmit.
    ///
    /// # Errors
    /// [`HiddenServiceError`] if the chunk is too large or this side has closed.
    pub fn send_data(&mut self, chunk: &[u8], now: Instant) -> Result<Vec<u8>, HiddenServiceError> {
        if chunk.len() > MAX_CHUNK {
            return Err(HiddenServiceError::Other(format!("{} bytes do not fit in one frame", chunk.len())));
        }
        let sealed = self.session.seal(chunk)?;
        self.track(sealed, now)
    }

    /// Seal this side's end-of-stream. `None` if already sent.
    ///
    /// # Errors
    /// [`HiddenServiceError`] if sealing fails.
    pub fn send_close(&mut self, now: Instant) -> Result<Option<Vec<u8>>, HiddenServiceError> {
        if self.close_sent {
            return Ok(None);
        }
        let sealed = self.session.seal_close()?;
        self.close_sent = true;
        self.track(sealed, now).map(Some)
    }

    /// The acknowledgement to transmit, if one is due. It describes what has
    /// arrived by now.
    pub fn take_ack(&mut self) -> Option<Vec<u8>> {
        if !std::mem::take(&mut self.ack_due) {
            return None;
        }
        self.unacknowledged = 0;
        self.ack_at = None;
        let mut bitmap = 0u128;
        for &seq in self.held.keys() {
            if seq > self.expected && seq - self.expected <= WINDOW {
                bitmap |= 1u128 << (seq - self.expected - 1);
            }
        }
        let sealed = self.session.seal_ack(self.expected, bitmap).ok()?;
        encode_rendezvous_data(&sealed).ok()
    }

    /// Handle one received `RENDEZVOUS_DATA` message and return what to
    /// retransmit because of it. Anything forged or malformed is dropped.
    pub fn on_message(&mut self, message: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let Ok(sealed) = decode_rendezvous_data(message) else { return Vec::new() };
        let Ok(frame) = self.session.open(&sealed) else { return Vec::new() };
        self.heard = true;
        match frame {
            OpenedFrame::Ack { next, bitmap } => self.on_ack(next, bitmap, now),
            OpenedFrame::Data { seq, data } => self.on_frame(seq, Delivery::Data(data), now),
            OpenedFrame::Close { seq } => self.on_frame(seq, Delivery::Close, now),
        }
    }

    /// Whether the peer has shown that it holds the session keys.
    #[must_use]
    pub fn heard_peer(&self) -> bool {
        self.heard
    }

    /// Make an acknowledgement due without waiting for data: it tells the peer
    /// that this side has the session.
    pub fn greet(&mut self) {
        self.ack_due = true;
    }

    fn on_frame(&mut self, seq: u64, delivery: Delivery, now: Instant) -> Vec<Vec<u8>> {
        // Already delivered or held: the sender missed the acknowledgement.
        let duplicate = seq < self.expected || self.held.contains_key(&seq);
        if !duplicate {
            if seq - self.expected >= WINDOW || self.peer_closed {
                return Vec::new();
            }
            self.held.insert(seq, delivery);
            self.deliver();
        }
        self.unacknowledged += 1;
        if duplicate || !self.held.is_empty() || self.unacknowledged >= ACK_EVERY {
            self.ack_due = true;
        } else {
            self.ack_at.get_or_insert(now + ACK_DELAY);
        }
        Vec::new()
    }

    fn deliver(&mut self) {
        while self.ready.len() < MAX_READY && !self.peer_closed {
            let Some(next) = self.held.remove(&self.expected) else { break };
            self.expected += 1;
            if next == Delivery::Close {
                self.peer_closed = true;
                self.held.clear();
            }
            self.ready.push_back(next);
        }
    }

    /// The next item for the application. Taking it may let held frames
    /// through, which makes an acknowledgement due.
    pub fn take(&mut self) -> Option<Delivery> {
        let item = self.ready.pop_front()?;
        let before = self.expected;
        self.deliver();
        self.ack_due |= self.expected != before;
        Some(item)
    }

    fn on_ack(&mut self, next: u64, bitmap: u128, now: Instant) -> Vec<Vec<u8>> {
        if next > self.next_seq || next < self.peer_next {
            return Vec::new(); // claims frames never sent, or is out of date
        }
        self.last_heard = now;
        self.peer_next = next;
        let mut newly = 0u32;
        let mut sample = None;
        let remaining = self.unacked.split_off(&next);
        for o in std::mem::replace(&mut self.unacked, remaining).into_values() {
            if !o.sacked {
                newly += 1;
                if o.transmissions == 1 {
                    sample = Some(now.saturating_duration_since(o.sent_at));
                }
            }
        }
        for (&seq, o) in &mut self.unacked {
            let offset = seq - next;
            if !o.sacked && offset >= 1 && offset <= WINDOW && bitmap & (1u128 << (offset - 1)) != 0 {
                o.sacked = true;
                newly += 1;
                if o.transmissions == 1 {
                    sample = Some(now.saturating_duration_since(o.sent_at));
                }
            }
        }
        if let Some(sample) = sample {
            let _ = self.rtt.sample(sample.as_secs_f64());
        }
        if newly > 0 {
            self.congestion.on_ack(newly);
        }

        // A frame with enough acknowledged above it is lost: resend it now,
        // once per round trip.
        let wait = Duration::from_secs_f64(self.rtt.srtt().unwrap_or(1.0) * 1.25);
        let mut above = self.unacked.values().filter(|o| o.sacked).count();
        let mut out = Vec::new();
        let mut first_lost = None;
        for (&seq, o) in &mut self.unacked {
            if o.sacked {
                above -= 1;
            } else if above >= REORDER_THRESHOLD && now.saturating_duration_since(o.sent_at) >= wait {
                o.sent_at = now;
                o.transmissions += 1;
                first_lost.get_or_insert(seq);
                out.push(o.message.clone());
            }
        }
        if let Some(seq) = first_lost {
            self.react_to_loss(seq, false);
        }
        out
    }

    fn react_to_loss(&mut self, seq: u64, timeout: bool) {
        if seq >= self.recover {
            self.congestion.on_loss(timeout);
            self.recover = self.next_seq;
        }
    }

    /// Delayed acknowledgements and retransmission timeouts. Call often.
    ///
    /// # Errors
    /// [`HiddenServiceError`] once the other side has been silent too long.
    pub fn on_timer(&mut self, now: Instant) -> Result<Vec<Vec<u8>>, HiddenServiceError> {
        let mut out = Vec::new();
        if self.ack_at.is_some_and(|at| now >= at) {
            self.ack_at = None;
            self.ack_due = true;
        }
        if self.unacked.is_empty() {
            return Ok(out);
        }
        if now.saturating_duration_since(self.last_heard) >= DEAD_AFTER {
            return Err(HiddenServiceError::Other("the other side of the tunnel stopped answering".to_string()));
        }
        let rto = Duration::from_secs_f64(self.rtt.rto());
        // If the peer holds everything but has not delivered it, resend the
        // oldest anyway, so a lost acknowledgement cannot stall the tunnel.
        let probe = if self.in_flight() == 0 { self.unacked.keys().next().copied() } else { None };
        let mut first_lost = None;
        for (&seq, o) in &mut self.unacked {
            if o.sacked && probe != Some(seq) {
                continue;
            }
            let backoff = rto.saturating_mul(1 << (o.transmissions - 1).min(5)).min(MAX_BACKOFF);
            if now.saturating_duration_since(o.sent_at) >= backoff {
                o.sent_at = now;
                o.transmissions += 1;
                if probe.is_none() {
                    first_lost.get_or_insert(seq);
                }
                out.push(o.message.clone());
                // One at a time: its acknowledgement says what else is missing.
                break;
            }
        }
        if let Some(seq) = first_lost {
            self.react_to_loss(seq, true);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(now: Instant) -> (Tunnel, Tunnel) {
        let (c2s, s2c, cookie) = ([1u8; 32], [2u8; 32], [3u8; 20]);
        (
            Tunnel::new(HsSession::new(&c2s, &s2c, &cookie, false).unwrap(), now),
            Tunnel::new(HsSession::new(&c2s, &s2c, &cookie, true).unwrap(), now),
        )
    }

    /// A small deterministic generator, so a failure can be reproduced.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// Send `len` bytes each way over a link that loses `loss` percent of
    /// messages, delays them by 40 to 60 ms (so they reorder) and duplicates
    /// a few. Returns the simulated time taken.
    fn transfer(len: usize, loss: u64, seed: u64) -> Duration {
        let start = Instant::now();
        let mut now = start;
        let (a, b) = pair(now);
        let mut ends = [a, b];
        let data: [Vec<u8>; 2] = [(0..len).map(|i| i as u8).collect(), (0..len).map(|i| (i * 7) as u8).collect()];
        let mut sent = [0usize; 2];
        let mut got = [Vec::new(), Vec::new()];
        let mut closed = [false; 2];
        let mut wire: Vec<(Instant, usize, Vec<u8>)> = Vec::new();
        let mut rng = Rng(seed);
        while !(closed[0] && closed[1]) {
            assert!(now - start < Duration::from_secs(600), "stalled at {} and {} bytes", got[0].len(), got[1].len());
            let mut out: Vec<(usize, Vec<u8>)> = Vec::new();
            for i in 0..2 {
                while ends[i].can_send() && sent[i] < len {
                    let end = (sent[i] + MAX_CHUNK).min(len);
                    out.push((1 - i, ends[i].send_data(&data[i][sent[i]..end], now).unwrap()));
                    sent[i] = end;
                }
                if sent[i] == len {
                    out.extend(ends[i].send_close(now).unwrap().map(|m| (1 - i, m)));
                }
                out.extend(ends[i].on_timer(now).unwrap().into_iter().map(|m| (1 - i, m)));
                while let Some(item) = ends[i].take() {
                    match item {
                        Delivery::Data(d) => got[i].extend(d),
                        Delivery::Close => closed[i] = true,
                    }
                }
                out.extend(ends[i].take_ack().map(|m| (1 - i, m)));
            }
            let due: Vec<_> = {
                let (due, later) = wire.drain(..).partition(|(at, _, _)| *at <= now);
                wire = later;
                due
            };
            for (_, to, message) in due {
                out.extend(ends[to].on_message(&message, now).into_iter().map(|m| (1 - to, m)));
                out.extend(ends[to].take_ack().map(|m| (1 - to, m)));
            }
            for (to, message) in out {
                if rng.below(100) < loss {
                    continue;
                }
                let copies = if rng.below(100) == 0 { 2 } else { 1 };
                for _ in 0..copies {
                    wire.push((now + Duration::from_millis(40 + rng.below(20)), to, message.clone()));
                }
            }
            now += Duration::from_millis(2);
        }
        assert_eq!(got[0], data[1]);
        assert_eq!(got[1], data[0]);
        now - start
    }

    #[test]
    fn test_transfer_arrives_complete_without_loss() {
        assert!(transfer(200_000, 0, 1) < Duration::from_secs(10));
    }

    #[test]
    fn test_transfer_arrives_complete_despite_loss() {
        for (loss, seed) in [(1, 2), (2, 3), (5, 4), (10, 5), (25, 6)] {
            let took = transfer(100_000, loss, seed);
            assert!(took < Duration::from_secs(300), "{loss}% loss took {took:?}");
        }
    }

    #[test]
    fn test_a_frame_never_exceeds_one_cell() {
        let now = Instant::now();
        let (mut client, _) = pair(now);
        let message = client.send_data(&vec![0u8; MAX_CHUNK], now).unwrap();
        assert!(message.len() <= crate::hswire::fragment_mtu(4).unwrap(), "{} bytes", message.len());
        assert!(client.send_data(&vec![0u8; MAX_CHUNK + 1], now).is_err());
    }

    #[test]
    fn test_nothing_is_delivered_past_a_hole_or_twice() {
        let now = Instant::now();
        let (mut client, mut service) = pair(now);
        let first = client.send_data(b"one", now).unwrap();
        let second = client.send_data(b"two", now).unwrap();
        service.on_message(&second, now);
        assert!(service.take().is_none());
        service.on_message(&first, now);
        service.on_message(&first, now);
        assert_eq!(service.take().unwrap(), Delivery::Data(b"one".to_vec()));
        assert_eq!(service.take().unwrap(), Delivery::Data(b"two".to_vec()));
        assert!(service.take().is_none());
    }

    #[test]
    fn test_forged_and_reflected_messages_are_ignored() {
        let now = Instant::now();
        let (mut client, mut service) = pair(now);
        let mut forged = client.send_data(b"x", now).unwrap();
        // reflected back to its sender
        assert!(client.on_message(&forged, now).is_empty());
        *forged.last_mut().unwrap() ^= 1;
        assert!(service.on_message(&forged, now).is_empty());
        assert!(client.take().is_none() && service.take().is_none());
    }

    #[test]
    fn test_a_silent_peer_ends_the_tunnel() {
        let start = Instant::now();
        let (mut client, _) = pair(start);
        client.send_data(b"x", start).unwrap();
        assert!(client.on_timer(start + Duration::from_secs(30)).is_ok());
        assert!(client.on_timer(start + DEAD_AFTER).is_err());
    }

    #[test]
    fn test_an_application_that_stops_reading_stalls_but_does_not_end_the_tunnel() {
        let mut now = Instant::now();
        let (mut client, mut service) = pair(now);
        let mut sent = 0;
        let mut taken = 0;
        for round in 0..20_000 {
            if client.can_send() && sent < 1000 {
                let message = client.send_data(&[1], now).unwrap();
                sent += 1;
                service.on_message(&message, now);
            }
            for message in client.on_timer(now).unwrap() {
                service.on_message(&message, now);
            }
            for message in service.on_timer(now).unwrap() {
                client.on_message(&message, now);
            }
            if round == 10_000 {
                assert!(sent <= MAX_READY + WINDOW as usize, "unread data is bounded, sent {sent}");
            }
            if round > 10_000 {
                while service.take().is_some() {
                    taken += 1;
                }
            }
            if let Some(ack) = service.take_ack() {
                client.on_message(&ack, now);
            }
            now += Duration::from_millis(20);
        }
        assert_eq!(taken, 1000);
    }

    #[test]
    fn test_one_acknowledgement_covers_everything_that_arrived_before_it_was_sent() {
        let now = Instant::now();
        let (mut client, mut service) = pair(now);
        for _ in 0..4 {
            let message = client.send_data(b"x", now).unwrap();
            assert!(service.on_message(&message, now).is_empty());
        }
        let ack = service.take_ack().expect("an acknowledgement is due");
        assert!(service.take_ack().is_none(), "only one, not one for every second frame");
        client.on_message(&ack, now);
        assert!(client.all_acknowledged());
    }
}
