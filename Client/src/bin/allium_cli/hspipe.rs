//! A rendezvous circuit and its [`Tunnel`], with one thread that reads the
//! circuit and one that sends the acknowledgements and resends. Every send
//! waits out a random delay, and reading must not wait with it: cells would
//! pile up unread until the other side resent everything, again and again.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use allium::hiddenservice::HsSession;
use allium::hstunnel::{Delivery, Tunnel, MAX_CHUNK};
use allium::hswire::HsReassembler;

use crate::owned_circuit::OwnedCircuit;

/// How often timers are checked when nothing arrives.
const TICK: Duration = Duration::from_millis(20);
/// After closing, how long to stay quiet before leaving, so that a repeat of
/// the peer's last frame still gets acknowledged. Longer than the longest gap
/// between resends.
const LINGER: Duration = Duration::from_secs(5);
/// The longest a closed tunnel waits to get its own data acknowledged.
const CLOSE_LIMIT: Duration = Duration::from_secs(30);

struct State {
    tunnel: Tunnel,
    failed: Option<String>,
    closed_at: Option<Instant>,
    /// Waiting for the sending thread. Acknowledgements are not queued here:
    /// see [`Tunnel::take_ack`].
    outbox: VecDeque<Vec<u8>>,
    /// The reading thread has left.
    finished: bool,
}

impl State {
    fn queue(&mut self, messages: impl IntoIterator<Item = Vec<u8>>) {
        for message in messages {
            // A resend that falls due again before it has gone out is one send.
            if !self.outbox.contains(&message) {
                self.outbox.push_back(message);
            }
        }
    }
}

struct Shared {
    circuit: OwnedCircuit,
    state: Mutex<State>,
    changed: Condvar,
    /// There may be something for the sending thread.
    to_send: Condvar,
    abandoned: AtomicBool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Send whole messages down the circuit. Not called with the state locked.
    fn transmit(&self, messages: impl IntoIterator<Item = Vec<u8>>) {
        for message in messages {
            if let Err(e) = crate::hsclient::hs_send_over_builder(&self.circuit, &message) {
                self.lock().failed.get_or_insert(format!("the circuit cannot send: {e}"));
                self.changed.notify_all();
                return;
            }
        }
    }
}

/// The application's handle. Once it is dropped the thread stays just long
/// enough to finish delivering. Dropping does not send an end-of-stream: only
/// [`HsPipe::close`] says the data ended cleanly.
pub(crate) struct HsPipe {
    shared: Arc<Shared>,
}

fn broken(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

impl HsPipe {
    pub(crate) fn start(circuit: OwnedCircuit, session: HsSession, reassembler: HsReassembler, handshake: Handshake) -> HsPipe {
        let shared = Arc::new(Shared {
            circuit,
            state: Mutex::new(State {
                tunnel: Tunnel::new(session, Instant::now()),
                failed: None,
                closed_at: None,
                outbox: VecDeque::new(),
                finished: false,
            }),
            changed: Condvar::new(),
            to_send: Condvar::new(),
            abandoned: AtomicBool::new(false),
        });
        let for_thread = Arc::clone(&shared);
        std::thread::spawn(move || drive(&for_thread, reassembler, &handshake));
        let for_sender = Arc::clone(&shared);
        std::thread::spawn(move || send_queued(&for_sender));
        HsPipe { shared }
    }

    /// Send all of `data`, waiting while the window is full.
    pub(crate) fn send(&self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(MAX_CHUNK) {
            let mut state = self.shared.lock();
            loop {
                if let Some(why) = &state.failed {
                    return Err(broken(why));
                }
                if state.tunnel.peer_closed() || state.closed_at.is_some() {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the session is closed"));
                }
                if state.tunnel.can_send() {
                    break;
                }
                state = self.shared.changed.wait_timeout(state, TICK).unwrap_or_else(|p| p.into_inner()).0;
            }
            let message = state.tunnel.send_data(chunk, Instant::now()).map_err(io::Error::other)?;
            drop(state);
            self.shared.transmit([message]);
        }
        Ok(())
    }

    /// The next item in order, or `None` if none arrived within `timeout`.
    pub(crate) fn receive(&self, timeout: Duration) -> io::Result<Option<Delivery>> {
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.lock();
        loop {
            if let Some(item) = state.tunnel.take() {
                self.shared.to_send.notify_one();
                return Ok(Some(item));
            }
            if let Some(why) = &state.failed {
                return Err(broken(why));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            state = self.shared.changed.wait_timeout(state, remaining).unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    /// Send this side's end-of-stream.
    pub(crate) fn close(&self) {
        let mut state = self.shared.lock();
        state.closed_at.get_or_insert_with(Instant::now);
        let message = state.tunnel.send_close(Instant::now()).ok().flatten();
        drop(state);
        self.shared.transmit(message);
    }
}

impl Drop for HsPipe {
    fn drop(&mut self) {
        self.shared.lock().closed_at.get_or_insert_with(Instant::now);
        self.shared.abandoned.store(true, Ordering::SeqCst);
    }
}

/// The service's session-key message, and what this end has to do about it: it is
/// sent once over links that lose packets, and nothing works without it.
pub(crate) enum Handshake {
    /// The service's end: send it again until the client is heard from.
    Announce(Vec<u8>),
    /// The client's end: say it has arrived, now and whenever it arrives again.
    Acknowledge(Vec<u8>),
}

/// How long the service goes on repeating its session key to a silent client.
const ANNOUNCE_LIMIT: Duration = Duration::from_secs(30);

fn drive(shared: &Shared, mut reassembler: HsReassembler, handshake: &Handshake) {
    let started = Instant::now();
    let mut last_received = started;
    let mut announce_after = Duration::from_millis(750);
    let mut next_announce = started + announce_after;
    if let Handshake::Acknowledge(_) = handshake {
        shared.lock().tunnel.greet();
        shared.to_send.notify_one();
    }
    loop {
        // Waited for without the circuit lock, so sending is never blocked.
        let readable = match crate::transport::wait_readable(shared.circuit.raw_fd(), TICK) {
            Ok(readable) => readable,
            Err(e) => {
                shared.lock().failed.get_or_insert(e.to_string());
                false
            }
        };
        if readable {
            let raw = shared.circuit.lock().receive(Some(Duration::from_millis(250)));
            if let Ok(Ok(Some(message))) = raw.map(|raw| reassembler.push(&raw)) {
                last_received = Instant::now();
                let mut state = shared.lock();
                match handshake {
                    Handshake::Acknowledge(seen) if *seen == message => state.tunnel.greet(),
                    _ => {
                        let resend = state.tunnel.on_message(&message, last_received);
                        state.queue(resend);
                    }
                }
            }
        }
        shared.circuit.keepalive_if_due();

        let abandoned = shared.abandoned.load(Ordering::SeqCst);
        let mut state = shared.lock();
        if let Handshake::Announce(message) = handshake {
            let now = Instant::now();
            if !state.tunnel.heard_peer() && now >= next_announce && now.duration_since(started) < ANNOUNCE_LIMIT {
                state.queue([message.clone()]);
                announce_after = (announce_after * 2).min(Duration::from_secs(2));
                next_announce = now + announce_after;
            }
        }
        match state.tunnel.on_timer(Instant::now()) {
            Ok(due) => state.queue(due),
            Err(e) => {
                state.failed.get_or_insert(e.to_string());
            }
        }
        if abandoned {
            // Nobody will read it, but it must still be acknowledged.
            while state.tunnel.take().is_some() {}
        }
        let done = state.failed.is_some()
            || (abandoned
                && state.closed_at.is_some_and(|at| {
                    at.elapsed() >= CLOSE_LIMIT || (state.tunnel.all_acknowledged() && last_received.elapsed() >= LINGER)
                }));
        state.finished = done;
        drop(state);
        shared.to_send.notify_one();
        shared.changed.notify_all();
        if done {
            return;
        }
    }
}

/// Send what the reading thread has queued, and any acknowledgement due.
fn send_queued(shared: &Shared) {
    let mut state = shared.lock();
    loop {
        if state.failed.is_some() {
            return;
        }
        // One of each per turn, so neither can hold the other back.
        let resend = state.outbox.pop_front();
        let ack = state.tunnel.take_ack();
        if resend.is_some() || ack.is_some() {
            drop(state);
            shared.transmit(ack.into_iter().chain(resend));
            state = shared.lock();
        } else if state.finished {
            return;
        } else {
            state = shared.to_send.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }
}
