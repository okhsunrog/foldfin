//! Errors callers can classify without parsing log messages.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP/2: {0}")]
    H2(#[from] h2::Error),
    #[error("TLS: {0}")]
    Tls(#[source] anyhow::Error),
    #[error("protocol: {0}")]
    Protocol(#[from] anyhow::Error),
    #[error("request rejected (HTTP {0})")]
    Rejected(u16),
    #[error("timed out during {0}")]
    Timeout(&'static str),
    #[error("CONNECT-IP control stream ended")]
    ControlClosed,
    #[error("peer cancelled CONNECT-IP")]
    PeerCancelled,
    #[error("local packet device closed")]
    DeviceClosed,
    #[error("carrier closed")]
    Closed,
    #[error("path payload capacity {available} is below required MTU {required}")]
    PathMtu { required: usize, available: usize },
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Stable, non-sensitive evidence for a failed running VPN carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LossKind {
    ControlClosed,
    PeerCancelled,
    DeviceClosed,
    DatagramTimeout,
    Timeout,
    Reset,
    Closed,
    PathMtu,
    Io,
    Protocol,
    Rejected,
    Tls,
    Other,
}

impl Error {
    pub fn loss_kind(&self) -> LossKind {
        match self {
            Self::ControlClosed => LossKind::ControlClosed,
            Self::PeerCancelled => LossKind::PeerCancelled,
            Self::DeviceClosed => LossKind::DeviceClosed,
            Self::Timeout("H3 VPN datagram probe") => LossKind::DatagramTimeout,
            Self::Timeout(_) => LossKind::Timeout,
            Self::Io(e) if e.kind() == std::io::ErrorKind::ConnectionReset => LossKind::Reset,
            Self::Io(_) => LossKind::Io,
            Self::Closed => LossKind::Closed,
            Self::PathMtu { .. } => LossKind::PathMtu,
            Self::Protocol(_) | Self::H2(_) => LossKind::Protocol,
            Self::Rejected(_) => LossKind::Rejected,
            Self::Tls(_) => LossKind::Tls,
            _ => LossKind::Other,
        }
    }

    /// Only used after TLS negotiation, on the established H2 stream/driver.
    #[cfg(any(feature = "client", feature = "server"))]
    pub(crate) fn established_h2(e: h2::Error) -> Self {
        match e.reason() {
            Some(h2::Reason::CANCEL) => Self::PeerCancelled,
            Some(h2::Reason::NO_ERROR) => Self::ControlClosed,
            _ if e
                .get_io()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::UnexpectedEof) =>
            {
                Self::Closed
            }
            _ if e.get_io().is_some_and(Self::retryable_io) => Self::Io(e.into_io().unwrap()),
            _ => Self::H2(e),
        }
    }

    pub(crate) fn retryable_io(error: &std::io::Error) -> bool {
        use std::io::ErrorKind::*;
        matches!(
            error.kind(),
            ConnectionRefused
                | ConnectionReset
                | ConnectionAborted
                | NetworkUnreachable
                | HostUnreachable
                | TimedOut
                | BrokenPipe
        )
    }

    /// Conservative candidate fallback: certificate, authentication, policy and
    /// unclassified protocol failures never trigger another transport.
    pub fn permits_transport_fallback(&self) -> bool {
        match self {
            Self::Timeout(_) | Self::PathMtu { .. } | Self::Closed | Self::ControlClosed => true,
            Self::Rejected(501) => true,
            Self::Unsupported("QUIC datagrams") => true,
            Self::Io(error) => Self::retryable_io(error),
            Self::H2(error) => error.get_io().is_some_and(Self::retryable_io),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_never_masks_identity_authorization_or_protocol_failure() {
        for error in [
            Error::Tls(anyhow::anyhow!("untrusted certificate")),
            Error::Rejected(401),
            Error::Rejected(403),
            Error::Rejected(409),
            Error::Unsupported("invalid capsule negotiation"),
            Error::Protocol(anyhow::anyhow!("malformed frame")),
        ] {
            assert!(!error.permits_transport_fallback(), "{error}");
        }
        for error in [
            Error::Timeout("QUIC handshake"),
            Error::Rejected(501),
            Error::PathMtu {
                required: 1280,
                available: 1200,
            },
            Error::Io(std::io::ErrorKind::ConnectionRefused.into()),
        ] {
            assert!(error.permits_transport_fallback(), "{error}");
        }
    }
}
