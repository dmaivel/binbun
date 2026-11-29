//! A stub someone else started (QEMU's, gdbserver in a virtual machine
//! through a forwarded port, rr's later): its address, the rule on which
//! ones are reached, and the stream to it ([`crate::target::Target::connect`]
//! speaks over it).
//!
//! The Remote Serial Protocol has no authentication: whoever reaches the
//! port controls the program, and through it maybe its machine. A loopback
//! address or a Unix socket is reached from this machine only; any other
//! host is refused, before anything is connected, unless the caller allows
//! it.

use std::fmt;
use std::fs::File;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use crate::Error;

/// Where a stub listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// `host:port`, TCP (`[::1]:1234` for an IPv6 address).
    Tcp {
        /// The host, a name or an address (without brackets).
        host: String,
        /// The port.
        port: u16,
    },
    /// A Unix socket's path (anything with a `/`).
    Unix(PathBuf),
}

impl Address {
    /// `text` as an address: a path if it has a `/`, else `host:port`.
    ///
    /// # Errors
    ///
    /// [`Error::Connect`] if it is neither.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.contains('/') {
            return Ok(Self::Unix(PathBuf::from(text)));
        }
        let neither = || {
            Error::Connect(format!(
                "{text:?} is neither host:port nor a Unix socket's path"
            ))
        };
        let (host, port) = text.rsplit_once(':').ok_or_else(neither)?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        if host.is_empty() {
            return Err(neither());
        }
        let port = port.parse().map_err(|_| neither())?;
        Ok(Self::Tcp {
            host: host.to_owned(),
            port,
        })
    }

    /// Whether it is reached from this machine only: a Unix socket,
    /// `localhost`, or a loopback address.
    pub fn is_local(&self) -> bool {
        match self {
            Self::Unix(_) => true,
            Self::Tcp { host, .. } => {
                host.eq_ignore_ascii_case("localhost")
                    || host
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| ip.to_canonical().is_loopback())
            }
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp { host, port } if host.contains(':') => write!(f, "[{host}]:{port}"),
            Self::Tcp { host, port } => write!(f, "{host}:{port}"),
            Self::Unix(path) => write!(f, "{}", path.display()),
        }
    }
}

/// The stream to the stub at `address`, connected within `timeout` (TCP
/// without Nagle's delay: requests are small and wait for their replies).
/// A host not this machine's is refused unless `allow_remote`; a name
/// resolved then is connected at its loopback addresses only.
///
/// # Errors
///
/// [`Error::Connect`]: the address refused, not resolved, or not
/// answering.
pub fn open(address: &Address, allow_remote: bool, timeout: Duration) -> Result<File, Error> {
    if !allow_remote && !address.is_local() {
        return Err(Error::Connect(format!(
            "{address} is not this machine, and the Remote Serial Protocol has no authentication: \
             anyone who reaches that port controls the program, and maybe its machine. Reach it \
             through an SSH tunnel (ssh -L 1234:localhost:1234 host, then connect to \
             localhost:1234), or allow remote addresses (allow_remote=True) only on a network \
             that is yours"
        )));
    }
    let failed = |error: std::io::Error| Error::Connect(format!("{address}: {error}"));
    match address {
        Address::Unix(path) => {
            let stream = UnixStream::connect(path).map_err(failed)?;
            Ok(File::from(OwnedFd::from(stream)))
        }
        Address::Tcp { host, port } => {
            let candidates: Vec<SocketAddr> = (host.as_str(), *port)
                .to_socket_addrs()
                .map_err(failed)?
                .filter(|candidate| allow_remote || candidate.ip().to_canonical().is_loopback())
                .collect();
            let mut last = None;
            for candidate in candidates {
                match TcpStream::connect_timeout(&candidate, timeout) {
                    Ok(stream) => {
                        stream.set_nodelay(true).map_err(failed)?;
                        return Ok(File::from(OwnedFd::from(stream)));
                    }
                    Err(error) => last = Some(error),
                }
            }
            Err(last.map_or_else(
                || Error::Connect(format!("{address}: no address of it to connect to")),
                failed,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_read_as_tcp_or_a_socket_path() {
        assert_eq!(
            Address::parse("localhost:1234").unwrap(),
            Address::Tcp {
                host: "localhost".to_owned(),
                port: 1234
            }
        );
        assert_eq!(
            Address::parse("[::1]:9").unwrap(),
            Address::Tcp {
                host: "::1".to_owned(),
                port: 9
            }
        );
        assert_eq!(
            Address::parse("./rr.sock").unwrap(),
            Address::Unix(PathBuf::from("./rr.sock"))
        );
        for bad in ["1234", ":1234", "host:", "host:65536", "host:port"] {
            assert!(
                matches!(Address::parse(bad), Err(Error::Connect(_))),
                "{bad}"
            );
        }
        assert_eq!(Address::parse("[::1]:9").unwrap().to_string(), "[::1]:9");
    }

    #[test]
    fn only_loopback_hosts_and_sockets_are_local() {
        for local in [
            "localhost:1",
            "LOCALHOST:1",
            "127.0.0.1:1",
            "127.3.2.1:1",
            "[::1]:1",
            "[::ffff:127.0.0.1]:1",
            "/tmp/stub",
        ] {
            assert!(Address::parse(local).unwrap().is_local(), "{local}");
        }
        for remote in [
            "10.0.0.2:1",
            "192.0.2.1:1",
            "[2001:db8::1]:1",
            "vm.example:1",
            "localhost.example:1",
        ] {
            assert!(!Address::parse(remote).unwrap().is_local(), "{remote}");
        }
    }

    #[test]
    fn a_remote_host_is_refused_before_any_connection() {
        // 192.0.2.1 (TEST-NET-1) never answers: a connection would wait.
        let address = Address::parse("192.0.2.1:1234").unwrap();
        let started = std::time::Instant::now();
        let Err(Error::Connect(why)) = open(&address, false, Duration::from_secs(30)) else {
            panic!("connected to a remote host without allow_remote");
        };
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(
            why.contains("no authentication") && why.contains("ssh -L"),
            "{why}"
        );
    }
}
