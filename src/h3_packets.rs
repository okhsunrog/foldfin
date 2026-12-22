//! One HTTP datagram reader per carrier, with bounded per-request delivery.
use crate::{
    error::{Error, Result},
    h3_transport::Datagrams,
};
use bytes::Bytes;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinHandle,
};
const QUEUE_BYTES: usize = 1024 * 1024;
const MAX_AGE: Duration = Duration::from_millis(100);
#[derive(Debug)]
struct Packet {
    bytes: Bytes,
    queued: Instant,
    _permit: OwnedSemaphorePermit,
}
struct Route {
    send: mpsc::Sender<Packet>,
    budget: Arc<Semaphore>,
    #[cfg(feature = "client")]
    probe: Option<Arc<crate::h3_probe::Probe>>,
    #[cfg(feature = "server")]
    echo: Option<Instant>,
}
#[derive(Default)]
pub(crate) struct Drops {
    pub invalid: AtomicU64,
    pub queue: AtomicU64,
    pub stale: AtomicU64,
}
impl Drops {
    fn total(&self) -> u64 {
        self.invalid.load(Ordering::Relaxed)
            + self.queue.load(Ordering::Relaxed)
            + self.stale.load(Ordering::Relaxed)
    }
}
struct Shared {
    routes: Mutex<HashMap<u64, Route>>,
    drops: Arc<Drops>,
    closed: std::sync::atomic::AtomicBool,
    terminal: std::sync::atomic::AtomicBool,
}
impl Shared {
    fn deliver(&self, id: u64, bytes: Bytes) {
        let routes = self.routes.lock().unwrap();
        let Some(route) = routes.get(&id) else {
            return;
        };
        if bytes.is_empty() || bytes.len() > crate::vpn::MTU {
            self.drops.invalid.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(permit) = route
            .budget
            .clone()
            .try_acquire_many_owned(bytes.len() as u32)
        else {
            self.drops.queue.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if route
            .send
            .try_send(Packet {
                bytes,
                queued: Instant::now(),
                _permit: permit,
            })
            .is_err()
        {
            self.drops.queue.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(any(feature = "client", feature = "server"))]
pub(crate) struct Capsules {
    shared: Arc<Shared>,
    id: u64,
}
#[cfg(any(feature = "client", feature = "server"))]
impl Capsules {
    pub(crate) fn send(&self, bytes: Bytes) {
        self.shared.deliver(self.id, bytes);
    }
}
pub struct Hub {
    shared: Arc<Shared>,
    datagrams: Datagrams,
    task: Option<JoinHandle<()>>,
}
impl Hub {
    pub fn new(mut datagrams: Datagrams) -> Self {
        let shared = Arc::new(Shared {
            routes: Mutex::new(HashMap::new()),
            drops: datagrams.1.clone(),
            closed: false.into(),
            terminal: false.into(),
        });
        let read = shared.clone();
        let send = datagrams.clone();
        let task = tokio::spawn(async move {
            loop {
                let (id, context, bytes) = match datagrams.recv_context().await {
                    Ok(v) => v,
                    Err(e) => {
                        read.terminal
                            .store(!e.permits_transport_fallback(), Ordering::Release);
                        break;
                    }
                };
                if context == 0 {
                    read.deliver(id, bytes);
                    continue;
                }
                #[cfg(any(feature = "client", feature = "server"))]
                if context == u64::from(crate::h3_probe::CONTEXT)
                    && bytes.len() == crate::vpn::H3_MTU
                {
                    let mut routes = read.routes.lock().unwrap();
                    let Some(route) = routes.get_mut(&id) else {
                        continue;
                    };
                    #[cfg(feature = "client")]
                    if let Some(probe) = &route.probe {
                        probe.acknowledge(&bytes);
                    }
                    #[cfg(feature = "server")]
                    if let Some(next) = &mut route.echo
                        && *next <= Instant::now() + Duration::from_millis(100)
                    {
                        // Two back-to-back checks at setup, then at most 10/s.
                        *next = (*next).max(Instant::now()) + Duration::from_millis(100);
                        drop(routes);
                        let _ = datagrams.send_context(id, crate::h3_probe::CONTEXT, bytes);
                    }
                }
            }
            read.closed.store(true, Ordering::Release);
            read.routes.lock().unwrap().clear();
        });
        Self {
            shared,
            datagrams: send,
            task: Some(task),
        }
    }
    pub fn subscribe(&self, id: u64) -> Result<(Sender, Receiver)> {
        let mut routes = self.shared.routes.lock().unwrap();
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        if routes.contains_key(&id) {
            return Err(Error::InvalidConfig(
                "datagram stream already registered".into(),
            ));
        }
        let (send, recv) = mpsc::channel(1024);
        routes.insert(
            id,
            Route {
                send,
                budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
                #[cfg(feature = "client")]
                probe: None,
                #[cfg(feature = "server")]
                echo: None,
            },
        );
        Ok((
            Sender {
                datagrams: self.datagrams.clone(),
                id,
            },
            Receiver {
                recv,
                shared: self.shared.clone(),
                id,
            },
        ))
    }
    #[cfg(feature = "client")]
    pub(crate) fn probes(&self) -> Vec<Arc<crate::h3_probe::Probe>> {
        self.shared
            .routes
            .lock()
            .unwrap()
            .values()
            .filter_map(|r| r.probe.clone())
            .collect()
    }
    #[cfg(feature = "client")]
    pub(crate) fn enable_probe(&self, id: u64) -> Result<Arc<crate::h3_probe::Probe>> {
        let probe = Arc::new(crate::h3_probe::Probe::new(self.datagrams.clone(), id));
        self.shared
            .routes
            .lock()
            .unwrap()
            .get_mut(&id)
            .ok_or(Error::Closed)?
            .probe = Some(probe.clone());
        Ok(probe)
    }
    #[cfg(feature = "server")]
    pub(crate) fn enable_echo(&self, id: u64) -> Result<()> {
        self.shared
            .routes
            .lock()
            .unwrap()
            .get_mut(&id)
            .ok_or(Error::Closed)?
            .echo = Some(Instant::now());
        Ok(())
    }
    pub fn dropped(&self) -> u64 {
        self.shared.drops.total()
    }
    pub async fn stop(&mut self) {
        if let Some(task) = self.task.as_mut() {
            task.abort();
            let _ = task.await;
        }
        self.task.take();
        self.shared.closed.store(true, Ordering::Release);
        self.shared.routes.lock().unwrap().clear();
    }
}
impl Drop for Hub {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
        self.shared.closed.store(true, Ordering::Release);
        self.shared.routes.lock().unwrap().clear();
    }
}
#[derive(Clone)]
pub struct Sender {
    datagrams: Datagrams,
    id: u64,
}
impl Sender {
    pub async fn require_vpn_mtu(&self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match self.datagrams.require_mtu(self.id, crate::vpn::H3_MTU) {
                Ok(()) => return Ok(()),
                Err(Error::PathMtu { .. }) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(error) => return Err(error),
            }
        }
    }
    /// Monitor even idle/receive-only sessions: small outgoing packets alone
    /// cannot establish that the path still supports the IPv6 minimum.
    #[cfg(any(feature = "client", feature = "server"))]
    pub(crate) async fn watch_vpn_mtu(&self) -> Result<()> {
        watch_vpn_mtu(|| self.datagrams.require_mtu(self.id, crate::vpn::H3_MTU)).await
    }
    #[cfg(any(feature = "client", feature = "server"))]
    pub(crate) async fn send_packet(&self, packet: &[u8]) -> Result<()> {
        self.datagrams.send_packet(self.id, packet).await
    }
    pub fn send(&self, packet: Bytes) -> Result<()> {
        // Do not allow small packets to keep an undersized VPN path alive until
        // the periodic check. The transport also checks the actual packet size.
        self.datagrams.require_mtu(self.id, crate::vpn::H3_MTU)?;
        self.datagrams.send(self.id, packet)
    }
}

#[cfg(any(feature = "client", feature = "server", test))]
async fn watch_vpn_mtu(check: impl Fn() -> Result<()>) -> Result<()> {
    // Quinn exposes current datagram capacity but no capacity-change notification.
    // This borrowed future lives inside the bridge; it owns no detached task.
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        check()?;
    }
}
pub struct Receiver {
    recv: mpsc::Receiver<Packet>,
    shared: Arc<Shared>,
    id: u64,
}
impl Receiver {
    #[cfg(any(feature = "client", feature = "server"))]
    pub(crate) fn capsules(&self) -> Capsules {
        Capsules {
            shared: self.shared.clone(),
            id: self.id,
        }
    }
    pub async fn recv(&mut self) -> Result<Bytes> {
        loop {
            let Some(packet) = self.recv.recv().await else {
                return if self.shared.terminal.load(Ordering::Acquire) {
                    Err(Error::Protocol(anyhow::anyhow!("datagram reader failed")))
                } else {
                    Err(Error::Closed)
                };
            };
            if packet.queued.elapsed() <= MAX_AGE {
                return Ok(packet.bytes);
            }
            self.shared.drops.stale.fetch_add(1, Ordering::Relaxed);
        }
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.shared.routes.lock().unwrap().remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn datagram_queue_enforces_bytes_age_and_releases_budget() {
        let (send, recv) = mpsc::channel(1024);
        let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
        let shared = Arc::new(Shared {
            routes: Mutex::new(HashMap::from([(
                0,
                Route {
                    send: send.clone(),
                    budget: budget.clone(),
                    #[cfg(feature = "client")]
                    probe: None,
                    #[cfg(feature = "server")]
                    echo: None,
                },
            )])),
            drops: Default::default(),
            closed: false.into(),
            terminal: false.into(),
        });
        let mut receiver = Receiver {
            recv,
            shared: shared.clone(),
            id: 0,
        };
        // No clock sleeps: the oldest packet is already past the delivery deadline.
        send.try_send(Packet {
            bytes: Bytes::from_static(b"old"),
            queued: Instant::now() - Duration::from_secs(1),
            _permit: budget.clone().try_acquire_many_owned(3).unwrap(),
        })
        .unwrap();
        shared.deliver(0, Bytes::from_static(b"new"));
        assert_eq!(receiver.recv().await.unwrap(), Bytes::from_static(b"new"));
        assert_eq!(shared.drops.total(), 1);
        assert_eq!(shared.drops.stale.load(Ordering::Relaxed), 1);
        assert_eq!(shared.drops.invalid.load(Ordering::Relaxed), 0);
        assert_eq!(budget.available_permits(), QUEUE_BYTES);
        for _ in 0..1024 {
            shared.deliver(0, Bytes::from(vec![1; 1280]));
        }
        assert_eq!(budget.available_permits(), QUEUE_BYTES % 1280);
        assert_eq!(shared.drops.total(), 1 + 1024 - (QUEUE_BYTES / 1280) as u64);
        assert_eq!(
            shared.drops.queue.load(Ordering::Relaxed),
            1024 - (QUEUE_BYTES / 1280) as u64
        );
        shared.deliver(0, Bytes::new());
        assert_eq!(shared.drops.invalid.load(Ordering::Relaxed), 1);
        drop(receiver);
        assert_eq!(budget.available_permits(), QUEUE_BYTES);
        assert!(shared.routes.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod mtu_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn capacity_loss_ends_idle_session_without_waiting_for_large_packet() {
        let capacity = Arc::new(AtomicUsize::new(1280));
        let checked = Arc::new(tokio::sync::Notify::new());
        let monitor = tokio::spawn({
            let capacity = capacity.clone();
            let checked = checked.clone();
            async move {
                watch_vpn_mtu(|| {
                    let available = capacity.load(Ordering::SeqCst);
                    checked.notify_one();
                    if available < 1280 {
                        Err(Error::PathMtu {
                            required: 1280,
                            available,
                        })
                    } else {
                        Ok(())
                    }
                })
                .await
            }
        });
        checked.notified().await;
        assert!(!monitor.is_finished());
        // The new path could still carry ACK-sized datagrams. No packet is sent:
        // the same monitor must fail for idle and receive-only sessions too.
        capacity.store(1200, Ordering::SeqCst);
        let error = tokio::time::timeout(Duration::from_secs(2), monitor)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            error,
            Error::PathMtu {
                required: 1280,
                available: 1200
            }
        ));
        assert!(error.permits_transport_fallback());
    }
}
