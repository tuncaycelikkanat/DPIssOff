//! Safe socket option configuration (`TCP_NODELAY`) strictly under `#![forbid(unsafe_code)]`
//! (`docs/REPOSITORY_STRUCTURE.md` §4, `ADR-V2-001`).

use std::error::Error;
use std::fmt;
use std::os::fd::AsFd;

use rustix::net::sockopt::{set_tcp_nodelay, tcp_nodelay};

/// Static, privacy-safe socket option error without raw FDs, IPs, or control characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SockOptError {
    /// Applying or reading `TCP_NODELAY` failed.
    TcpNoDelayFailed,
}

impl fmt::Display for SockOptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TcpNoDelayFailed => f.write_str("failed to configure TCP_NODELAY socket option"),
        }
    }
}

impl Error for SockOptError {}

/// Enables `TCP_NODELAY` on a relay socket to prevent Nagle buffering stalls on small records.
pub fn configure_relay_socket<Fd: AsFd>(fd: Fd) -> Result<(), SockOptError> {
    set_tcp_nodelay(fd, true).map_err(|_| SockOptError::TcpNoDelayFailed)
}

/// Queries whether `TCP_NODELAY` is currently enabled on `fd`.
pub fn is_tcp_nodelay_enabled<Fd: AsFd>(fd: Fd) -> Result<bool, SockOptError> {
    tcp_nodelay(fd).map_err(|_| SockOptError::TcpNoDelayFailed)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};

    use super::*;

    #[test]
    fn configures_tcp_nodelay_safely_on_loopback_socket_and_formats_static_error()
    -> Result<(), Box<dyn Error>> {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
        let addr = listener.local_addr()?;
        let stream = TcpStream::connect(addr)?;
        let (_accepted, _) = listener.accept()?;

        configure_relay_socket(&stream)?;
        assert!(is_tcp_nodelay_enabled(&stream)?);

        let msg = SockOptError::TcpNoDelayFailed.to_string();
        assert!(!msg.is_empty());
        assert!(!msg.chars().any(char::is_control));

        Ok(())
    }
}
