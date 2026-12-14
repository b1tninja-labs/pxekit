//! Receiving a datagram with a time limit, without losing datagrams.
//!
//! On Windows, a UDP socket whose blocking receive has timed out (`set_read_timeout`) can lose
//! a datagram that arrives afterwards: it is sent, and no receive ever returns it. Measured on
//! loopback (Windows 11 build 26300): in bad periods 12 to 26 datagrams in 100 sent to a socket
//! that polled with a 50 ms timeout were lost, none sent to a blocking or a non-blocking socket;
//! in other periods the rate fell below 1 in 100. A server that looks at its stop flag through
//! such a timeout therefore drops requests that arrive after it has been idle.
//! [`recv_within`] is the only way this crate receives a datagram: on Windows it polls a
//! non-blocking socket, elsewhere it uses the read timeout.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

/// A datagram is looked for without sleeping for this long, so a peer that answers at once (a
/// TFTP acknowledgement on a quiet segment) is not held back by the timer.
const SPIN: Duration = Duration::from_micros(200);
/// The shortest and longest sleep between two looks.
const NAP: (Duration, Duration) = (Duration::from_micros(500), Duration::from_millis(10));

/// Receive one datagram, waiting at most `wait` for it.
///
/// Every receive on `socket` must go through this function: on Windows it leaves the socket
/// non-blocking.
///
/// # Errors
///
/// [`io::ErrorKind::TimedOut`] (or `WouldBlock`, which some systems report instead) when nothing
/// arrived in time, and any other error of the socket as it is.
pub fn recv_within(
    socket: &UdpSocket,
    buf: &mut [u8],
    wait: Duration,
) -> io::Result<(usize, SocketAddr)> {
    if !cfg!(windows) {
        // A zero timeout is refused by the standard library.
        socket.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        return socket.recv_from(buf);
    }
    socket.set_nonblocking(true)?;
    let started = Instant::now();
    loop {
        match socket.recv_from(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            other => return other,
        }
        let waited = started.elapsed();
        if waited >= wait {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if waited < SPIN {
            thread::yield_now();
        } else {
            thread::sleep(
                (waited / 4)
                    .clamp(NAP.0, NAP.1)
                    .min(wait.saturating_sub(waited)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_is_returned_and_silence_lasts_as_long_as_asked() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut buf = [0u8; 512];
        let started = Instant::now();
        let quiet = recv_within(&rx, &mut buf, Duration::from_millis(30));
        // Linux reports an expired read timeout as `WouldBlock`.
        assert!(matches!(
            quiet.unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() >= Duration::from_millis(30));
        tx.send_to(&[7; 300], rx.local_addr().unwrap()).unwrap();
        let (n, from) = recv_within(&rx, &mut buf, Duration::from_secs(5)).unwrap();
        assert_eq!((n, from), (300, tx.local_addr().unwrap()));
    }

    /// The loss itself comes and goes with the state of the machine, so what is checked is its
    /// cause: no blocking receive with a timeout is left on the socket.
    #[cfg(windows)]
    #[test]
    fn on_windows_the_socket_is_never_left_on_a_blocking_timed_receive() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut buf = [0u8; 16];
        assert!(recv_within(&rx, &mut buf, Duration::from_millis(5)).is_err());
        let e = rx.recv_from(&mut buf).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(rx.read_timeout().unwrap(), None);
    }
}
