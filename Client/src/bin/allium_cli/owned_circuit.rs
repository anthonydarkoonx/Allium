//! The self-referential lifetime problem `CircuitPool`/`run_client` run into,
//! solved without `unsafe`.
//!
//! A built circuit has to keep working from inside `allium::socksproxy::Onion`
//! (`Arc<dyn Fn(&[u8]) + Send + Sync>`, implicitly `'static`) and from inside
//! spawned threads, so it cannot borrow a socket from a stack frame.
//! [`allium::circuit::CircuitBuilder`] therefore accepts a shared
//! `Arc<UdpSocket>` ([`allium::circuit::SockHandle::Shared`]) and owns a
//! reference-counted handle to the socket. [`OwnedCircuit`] keeps a second handle to read
//! the raw fd. No raw pointers, no lifetime extension, no `unsafe`; `Send` and
//! `Sync` are derived by the compiler (`Mutex<CircuitBuilder<'static>>` and
//! `Arc<UdpSocket>` are both `Send + Sync`).
use std::net::UdpSocket;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};

use allium::circuit::CircuitBuilder;

/// A `CircuitBuilder` and the `UdpSocket` it uses, bundled into one `'static`,
/// `Send + Sync` value that can live inside an `Arc<dyn Fn + Send + Sync>` or a
/// spawned thread's closure.
pub struct OwnedCircuit {
    builder: Mutex<CircuitBuilder<'static>>,
    sock: Arc<UdpSocket>,
}

impl OwnedCircuit {
    /// Move `sock` into an `Arc` and hand the caller-supplied `build` closure a
    /// shared handle to it, so it can call `CircuitBuilder::new(handle, ..)`.
    /// If `build` fails the handle is simply dropped.
    pub fn new<E>(
        sock: UdpSocket,
        build: impl FnOnce(Arc<UdpSocket>) -> Result<CircuitBuilder<'static>, E>,
    ) -> Result<Self, E> {
        // Cells can arrive many at a time, and on a hidden-service circuit a lost
        // one is never resent: the OS default buffer overflows.
        crate::helpers::set_large_rcvbuf(&sock);
        let sock = Arc::new(sock);
        let builder = build(Arc::clone(&sock))?;
        Ok(OwnedCircuit { builder: Mutex::new(builder), sock })
    }

    /// Lock the builder for exclusive use. Every send/receive/extend call
    /// on the wrapped `CircuitBuilder` goes through this.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, CircuitBuilder<'static>> {
        self.builder.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The wrapped socket's raw file descriptor. Reading it needs no lock: the fd is fixed at
    /// `UdpSocket::bind` time. Lets a caller `poll(2)` for readability without holding the
    /// builder's lock for the whole wait (see `CircuitTransport::receive`).
    pub fn raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn builder_stays_usable_after_being_moved_across_threads() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let owned = OwnedCircuit::new(sock, |s| {
            allium::circuit::CircuitBuilder::new(s, None, Duration::from_millis(50), None, true, false, 0, 0.0, None)
        })
        .unwrap();
        let owned = std::sync::Arc::new(owned);
        let moved = std::sync::Arc::clone(&owned);
        // Moving the Arc (and the OwnedCircuit it points to) to another
        // thread and using the builder there is exactly the scenario this
        // type exists for -- a receive-pump thread and the original
        // caller's thread both outliving the stack frame that created the
        // socket.
        let handle = std::thread::spawn(move || {
            let builder = moved.lock();
            assert_eq!(builder.hop_count(), 0);
        });
        handle.join().unwrap();
        assert_eq!(owned.lock().hop_count(), 0);
    }

    fn rcvbuf(fd: RawFd) -> libc::c_int {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is an open socket, and `value` and `len` describe a
        // buffer of the size `SO_RCVBUF` writes.
        let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &mut value as *mut libc::c_int as *mut libc::c_void, &mut len) };
        assert_eq!(rc, 0);
        value
    }

    #[test]
    fn the_socket_gets_a_larger_receive_buffer_than_the_default() {
        let default = rcvbuf(UdpSocket::bind("127.0.0.1:0").unwrap().as_raw_fd());
        let owned = OwnedCircuit::new(UdpSocket::bind("127.0.0.1:0").unwrap(), |s| {
            allium::circuit::CircuitBuilder::new(s, None, Duration::from_millis(50), None, true, false, 0, 0.0, None)
        })
        .unwrap();
        assert!(rcvbuf(owned.raw_fd()) > default);
    }

    #[test]
    fn failed_build_does_not_leak_or_panic() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let result = OwnedCircuit::new(sock, |s| {
            // send_jitter < 0.0 is the one documented way CircuitBuilder::new
            // itself fails -- exercises the Err path of `build` without
            // needing a live peer.
            allium::circuit::CircuitBuilder::new(s, None, Duration::from_millis(50), None, true, false, 0, -1.0, None)
        });
        assert!(result.is_err());
    }
}
