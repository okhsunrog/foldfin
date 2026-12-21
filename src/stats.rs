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
    pub(crate) fn tx(&self, n: usize) {
        self.record(&self.tx, &self.last_tx, n);
    }
    pub(crate) fn rx(&self, n: usize) {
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
