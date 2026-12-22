//! Payload counters exclude TLS/H2 framing and control capsules.
use std::time::Duration;
#[derive(Clone, Debug)]
pub enum SessionState {
    AwaitingConfiguration,
    Running,
    Closed,
    Failed { detail: String },
}
#[derive(Clone, Debug)]
pub struct TrafficStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    /// Packets discarded at this endpoint for exceeding the VPN MTU.
    pub mtu_drops: u64,
    pub uptime: Duration,
    /// Age of nonempty payload in either direction.
    pub since_last_payload: Option<Duration>,
    /// Inbound payload age, for peer reachability evidence.
    pub since_last_rx_payload: Option<Duration>,
}
#[cfg(any(feature = "client", feature = "server"))]
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) struct Counters {
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    first_rx: AtomicU64,
    tx: AtomicU64,
    rx: AtomicU64,
    started: Instant,
    mtu_drops: AtomicU64,
    last_tx: AtomicU64,
    last_rx: AtomicU64,
}
#[cfg(any(feature = "client", feature = "server"))]
impl Default for Counters {
    fn default() -> Self {
        Self {
            tx_packets: AtomicU64::default(),
            rx_packets: AtomicU64::default(),
            first_rx: AtomicU64::default(),
            tx: AtomicU64::new(0),
            rx: AtomicU64::new(0),
            started: Instant::now(),
            mtu_drops: AtomicU64::new(0),
            last_tx: AtomicU64::new(0),
            last_rx: AtomicU64::new(0),
        }
    }
}
#[cfg(any(feature = "client", feature = "server"))]
impl Counters {
    #[cfg(any(feature = "client", feature = "h3", test))]
    pub(crate) fn tx(&self, n: usize) {
        self.tx_batch(n, 1)
    }
    pub(crate) fn tx_batch(&self, n: usize, packets: u64) {
        if n > 0 {
            self.tx_packets.fetch_add(packets, Ordering::Relaxed);
        }
        self.record(&self.tx, &self.last_tx, n);
    }
    pub(crate) fn rx(&self, n: usize) {
        if n > 0 {
            self.rx_packets.fetch_add(1, Ordering::Relaxed);
            if self.first_rx.load(Ordering::Relaxed) == 0 {
                let _ = self.first_rx.compare_exchange(
                    0,
                    self.started.elapsed().as_micros() as u64 + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
        }
        self.record(&self.rx, &self.last_rx, n);
    }
    fn record(&self, bytes: &AtomicU64, last: &AtomicU64, n: usize) {
        if n != 0 {
            bytes.fetch_add(n as u64, Ordering::Relaxed);
            // Zero means no activity. Multiple server sessions share these
            // counters, so an older writer must not move time backwards.
            last.fetch_max(
                self.started.elapsed().as_micros() as u64 + 1,
                Ordering::Relaxed,
            );
        }
    }
    pub(crate) fn mtu_drop(&self) {
        if self.mtu_drops.fetch_add(1, Ordering::Relaxed) == 0 {
            tracing::warn!("oversized VPN packet dropped; check packet device MTU");
        }
    }
    pub(crate) fn snapshot(&self) -> TrafficStats {
        let tx = self.last_tx.load(Ordering::Relaxed);
        let rx = self.last_rx.load(Ordering::Relaxed);
        let uptime = self.started.elapsed();
        let age = |stamp: u64| {
            stamp
                .checked_sub(1)
                .map(|us| uptime.saturating_sub(Duration::from_micros(us)))
        };
        TrafficStats {
            tx_bytes: self.tx.load(Ordering::Relaxed),
            rx_bytes: self.rx.load(Ordering::Relaxed),
            mtu_drops: self.mtu_drops.load(Ordering::Relaxed),
            uptime,
            since_last_payload: age(tx.max(rx)),
            since_last_rx_payload: age(rx),
        }
    }
}
#[cfg(all(test, any(feature = "client", feature = "server")))]
mod tests {
    use super::*;
    #[test]
    fn upload_updates_activity_but_does_not_invent_inbound_evidence() {
        let counters = Counters::default();
        counters.tx(0);
        assert!(counters.snapshot().since_last_payload.is_none());
        counters.tx(12);
        assert!(counters.snapshot().since_last_payload.is_some());
        assert!(counters.snapshot().since_last_rx_payload.is_none());
        counters.rx(3);
        assert!(counters.snapshot().since_last_rx_payload.is_some());
    }
}

/// Read-only counters for one CONNECT-IP carrier. Handles never retain
/// the socket or packet device. A new carrier starts from zero.
#[cfg(feature = "client")]
#[derive(Clone)]
pub struct PayloadReader(pub(crate) std::sync::Arc<Counters>);
#[cfg(feature = "client")]
impl PayloadReader {
    pub fn snapshot(&self) -> TrafficStats {
        self.0.snapshot()
    }
    pub fn packets(&self) -> (u64, u64) {
        (
            self.0.tx_packets.load(Ordering::Relaxed),
            self.0.rx_packets.load(Ordering::Relaxed),
        )
    }
    pub fn first_rx_after(&self) -> Option<Duration> {
        self.0
            .first_rx
            .load(Ordering::Relaxed)
            .checked_sub(1)
            .map(Duration::from_micros)
    }
}

#[cfg(all(feature = "client", test))]
#[test]
fn reader_counts_batches_and_retains_first_receive() {
    let reader = PayloadReader(Default::default());
    reader.0.tx_batch(1800, 3);
    assert_eq!(reader.first_rx_after(), None);
    reader.0.rx(0);
    assert_eq!(reader.packets(), (3, 0));
    reader.0.rx(38);
    let first = reader.first_rx_after().unwrap();
    reader.0.rx(42);
    assert_eq!(reader.first_rx_after(), Some(first));
    assert_eq!(reader.packets(), (3, 2));
    assert_eq!(reader.snapshot().rx_bytes, 80);
}
