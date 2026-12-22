//! Per-carrier transport choices and opt-in measurements. No addresses,
//! credentials or packet contents enter the observer.
#[cfg(any(feature = "client", feature = "server"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::{num::NonZeroU32, sync::Arc};
#[cfg(any(feature = "client", feature = "server"))]
mod adaptive;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum QueuePolicy {
    #[default]
    Throughput,
    Responsive,
    /// Bound delay from competing inner VPN flows with a per-flow packet scheduler.
    Fair,
    /// Fair scheduling with per-carrier feedback. The VPN rate becomes a ceiling.
    Adaptive,
}

#[cfg(feature = "h3")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "cli",
    derive(clap::ValueEnum, serde::Serialize),
    serde(rename_all = "lowercase")
)]
pub enum Congestion {
    #[default]
    Cubic,
    /// Quinn's experimental BBR implementation.
    Bbr,
}

#[derive(Clone, Default)]
pub struct TransportConfig {
    pub queue: QueuePolicy,
    #[cfg(feature = "h3")]
    pub congestion: Congestion,
    /// Optional outbound CONNECT-IP pacing per tunnel in decimal Mbit/s.
    pub vpn_rate_mbps: Option<NonZeroU32>,
    /// Called on the connection task every 500 ms (250 ms for adaptive pacing). Must be nonblocking.
    pub on_sample: Option<Arc<dyn Fn(TransportStats) + Send + Sync>>,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "cli", derive(serde::Serialize))]
pub struct TransportStats {
    /// Process-local connection identifier.
    pub connection: u64,
    pub rtt_us: u64,
    pub min_rtt_us: u64,
    pub cwnd_bytes: u64,
    /// IP PMTU for TCP, maximum UDP payload for QUIC.
    pub path_mtu: u32,
    /// TCP bytes not yet sent or bytes in Quinn's outgoing DATAGRAM queue.
    pub queued_bytes: u64,
    /// TCP data bytes including retransmits or UDP payload bytes.
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    #[cfg_attr(feature = "cli", serde(flatten))]
    pub detail: TransportDetail,
    pub queue: QueueStats,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    feature = "cli",
    derive(serde::Serialize),
    serde(tag = "transport", rename_all = "lowercase")
)]
pub enum TransportDetail {
    H2 {
        acked_bytes: u64,
        rtt_var_us: u32,
        retransmissions: u32,
        unacked_segments: u32,
    },
    #[cfg(feature = "h3")]
    H3 {
        congestion: Congestion,
        lost_packets: u64,
        sent_packets: u64,
        congestion_events: u64,
        black_holes: u64,
    },
}

#[cfg(any(feature = "client", feature = "server", feature = "h3"))]
mod runtime {
    use super::*;

    #[cfg(any(feature = "client", feature = "server"))]
    use tokio::net::TcpStream;

    impl TransportConfig {
        #[cfg(any(feature = "client", feature = "server"))]
        pub(crate) fn prepare_tcp(&self, tcp: &TcpStream) -> std::io::Result<()> {
            tcp.set_nodelay(true)?;
            #[cfg(target_os = "linux")]
            if self.queue != QueuePolicy::Throughput {
                use std::os::fd::AsRawFd;
                let lowat = 64 * 1024u32;
                // SAFETY: the socket and integer are live throughout setsockopt.
                let rc = unsafe {
                    libc::setsockopt(
                        tcp.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        libc::TCP_NOTSENT_LOWAT,
                        (&lowat as *const u32).cast(),
                        size_of_val(&lowat) as _,
                    )
                };
                if rc < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        }

        #[cfg(any(feature = "client", feature = "server"))]
        pub(crate) fn tcp_monitor(&self, tcp: &TcpStream) -> Monitor {
            #[cfg(any(
                target_os = "android",
                all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
            ))]
            if let Some(callback) = self.on_sample.clone() {
                use std::os::fd::AsFd;
                match tcp.as_fd().try_clone_to_owned() {
                    Ok(fd) => {
                        return Monitor::new(self.queue, callback, move |id| tcp_info(&fd, id));
                    }
                    Err(error) => tracing::warn!(%error, "TCP statistics unavailable"),
                }
            }
            let _ = tcp;
            Monitor::default()
        }

        #[cfg(feature = "h3")]
        pub(crate) fn quic_monitor(&self, dgrams: crate::h3_transport::Datagrams) -> Monitor {
            let Some(callback) = self.on_sample.clone() else {
                return Monitor::default();
            };
            let congestion = self.congestion;
            // Sample before the first application datagram. Quinn reserves metadata
            // even for an empty queue, so the configured byte limit is too large.
            let limit = dgrams.send_buffer_space();
            Monitor::new(self.queue, callback, move |id| {
                Some(dgrams.snapshot(id, congestion, limit))
            })
        }
    }

    // The timer and any duplicate FD live only as long as the carrier driver.
    // Only adaptive pacing and explicit observers request samples.
    #[derive(Default)]
    pub(crate) struct Monitor(Option<(tokio::time::Interval, Box<dyn Fn() + Send + Sync>)>);
    impl Monitor {
        #[cfg(any(
            feature = "h3",
            any(
                target_os = "android",
                all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
            )
        ))]
        fn new(
            policy: QueuePolicy,
            callback: Arc<dyn Fn(TransportStats) + Send + Sync>,
            sample: impl Fn(u64) -> Option<TransportStats> + Send + Sync + 'static,
        ) -> Self {
            use std::{
                sync::atomic::{AtomicU64, Ordering},
                time::Duration,
            };
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let mut interval =
                tokio::time::interval(Duration::from_millis(if policy == QueuePolicy::Adaptive {
                    250
                } else {
                    500
                }));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            Self(Some((
                interval,
                Box::new(move || {
                    if let Some(stats) = sample(id) {
                        callback(stats)
                    }
                }),
            )))
        }
        pub(crate) async fn run(&mut self) {
            if let Some((timer, sample)) = &mut self.0 {
                loop {
                    timer.tick().await;
                    sample();
                }
            }
            std::future::pending().await
        }
    }

    #[cfg(any(
        target_os = "android",
        all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))
    ))]
    #[cfg(any(feature = "client", feature = "server"))]
    fn tcp_info(fd: &std::os::fd::OwnedFd, connection: u64) -> Option<TransportStats> {
        use std::os::fd::AsRawFd;
        // Bionic does not expose tcp_info in Rust libc. Linux UAPI appends
        // fields to the same native-endian prefix on both Android ABIs.
        let mut info = [0u8; 208];
        let mut len = info.len() as libc::socklen_t;
        // SAFETY: the kernel receives a writable array of exactly len bytes.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 || (len as usize) < info.len() {
            return None;
        }
        Some(decode_tcp(&info, connection))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[cfg(any(feature = "client", feature = "server"))]
    fn decode_tcp(info: &[u8; 208], connection: u64) -> TransportStats {
        let word = |i: usize| u32::from_ne_bytes(info[i..i + 4].try_into().unwrap());
        let wide = |i: usize| u64::from_ne_bytes(info[i..i + 8].try_into().unwrap());
        TransportStats {
            connection,
            rtt_us: word(68).into(),
            min_rtt_us: word(148).into(),
            cwnd_bytes: u64::from(word(80)) * u64::from(word(16)),
            path_mtu: word(60),
            queued_bytes: word(144).into(),
            tx_bytes: wide(200),
            rx_bytes: wide(128),
            queue: QueueStats::default(),
            detail: TransportDetail::H2 {
                acked_bytes: wide(120),
                rtt_var_us: word(72),
                retransmissions: word(100),
                unacked_segments: word(24),
            },
        }
    }

    #[cfg(all(
        test,
        target_os = "linux",
        any(target_env = "gnu", target_env = "musl"),
        any(feature = "client", feature = "server")
    ))]
    #[test]
    fn android_tcp_layout_matches_linux_uapi() {
        use libc::tcp_info as Info;
        use std::mem::offset_of;
        let offsets = [
            offset_of!(Info, tcpi_snd_mss),
            offset_of!(Info, tcpi_unacked),
            offset_of!(Info, tcpi_pmtu),
            offset_of!(Info, tcpi_rtt),
            offset_of!(Info, tcpi_rttvar),
            offset_of!(Info, tcpi_snd_cwnd),
            offset_of!(Info, tcpi_total_retrans),
            offset_of!(Info, tcpi_bytes_acked),
            offset_of!(Info, tcpi_bytes_received),
            offset_of!(Info, tcpi_notsent_bytes),
            offset_of!(Info, tcpi_min_rtt),
            offset_of!(Info, tcpi_bytes_sent),
        ];
        assert_eq!(
            offsets,
            [16, 24, 60, 68, 72, 80, 100, 120, 128, 144, 148, 200]
        );
        let mut raw = [0; 208];
        raw[200..].copy_from_slice(&u64::MAX.to_ne_bytes());
        assert_eq!(decode_tcp(&raw, 0).tx_bytes, u64::MAX);
    }
}
#[cfg(feature = "h3")]
impl QueuePolicy {
    pub(crate) fn datagram_bytes(self) -> usize {
        match self {
            Self::Throughput => 1024 * 1024,
            Self::Responsive | Self::Fair | Self::Adaptive => 64 * 1024,
        }
    }
}

#[cfg(any(feature = "client", feature = "server"))]
pub(crate) struct Pacer {
    next: tokio::time::Instant,
    rate: Option<NonZeroU32>,
    dynamic: Option<Arc<AtomicU64>>,
}

#[cfg(any(feature = "client", feature = "server"))]
impl Pacer {
    pub(crate) fn new(rate: Option<NonZeroU32>) -> Self {
        Self {
            next: tokio::time::Instant::now(),
            rate,
            dynamic: None,
        }
    }
    /// Permit a short burst to amortize timer wakeups. Idle time cannot build
    /// up a large credit and each direction owns its own clock.
    pub(crate) async fn wait(&mut self, bytes: usize) {
        let kbps = match &self.dynamic {
            Some(rate) => rate.load(Ordering::Relaxed),
            None => 0,
        };
        let kbps = if kbps > 0 {
            kbps
        } else if let Some(rate) = self.rate {
            u64::from(rate.get()) * 1000
        } else {
            return;
        };
        let now = tokio::time::Instant::now();
        if self.next > now + std::time::Duration::from_millis(2) {
            tokio::time::sleep_until(self.next).await;
        }
        let nanos = (bytes as u64 * 8_000_000).div_ceil(kbps);
        // Allow a late wakeup to catch up by at most one timer quantum.
        if now.saturating_duration_since(self.next) > std::time::Duration::from_millis(2) {
            self.next = now;
        }
        self.next += std::time::Duration::from_nanos(nanos);
    }
}

/// Cumulative for the current carrier. One sample per H2 batch or H3 packet.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "cli", derive(serde::Serialize))]
pub struct QueueStats {
    pub pacing_kbps: Option<u64>,
    pub submissions: u64,
    pub submission_wait_us: u64,
    pub max_submission_wait_us: u64,
    pub scheduled_packets: u64,
    pub flow_wait_us: u64,
    pub flow_drops: u64,
}

#[cfg(any(feature = "client", feature = "server"))]
#[derive(Clone, Default)]
pub(crate) struct PacketPolicy {
    pub queue: QueuePolicy,
    pub vpn_rate_mbps: Option<NonZeroU32>,
    stats: Option<Arc<std::sync::Mutex<QueueStats>>>,
    dynamic: Option<Arc<AtomicU64>>,
}

#[cfg(any(feature = "client", feature = "server"))]
impl PacketPolicy {
    /// Wrap the sink on a connection-local config so that a server never
    /// attributes one peer's queue delays to another peer.
    pub(crate) fn new(policy: &mut TransportConfig) -> Self {
        let mut result = Self {
            queue: policy.queue,
            vpn_rate_mbps: policy.vpn_rate_mbps,
            stats: None,
            dynamic: None,
        };
        let sink = policy.on_sample.take();
        let adaptive = policy.queue == QueuePolicy::Adaptive;
        if sink.is_some() || adaptive {
            let stats = sink
                .as_ref()
                .map(|_| Arc::new(std::sync::Mutex::new(QueueStats::default())));
            result.stats = stats.clone();
            let fixed = policy
                .vpn_rate_mbps
                .map(|rate| u64::from(rate.get()) * 1000);
            let ceiling = fixed.unwrap_or(10_000_000);
            // A zero target means no telemetry yet. Platforms without TCP_INFO
            // retain the explicit ceiling or unpaced fair scheduling.
            result.dynamic = adaptive.then(|| Arc::new(AtomicU64::new(0)));
            let controller = result
                .dynamic
                .clone()
                .map(|rate| (rate, std::sync::Mutex::new(adaptive::Controller::default())));
            policy.on_sample = Some(Arc::new(move |mut sample| {
                let mut pacing = fixed;
                if let Some((target, controller)) = &controller {
                    let previous = target.load(Ordering::Relaxed);
                    let rate = if previous == 0 {
                        adaptive::START_KBPS.min(ceiling)
                    } else {
                        previous
                    };
                    let next = controller.lock().unwrap().update(
                        std::time::Instant::now(),
                        &sample,
                        rate,
                        ceiling,
                    );
                    target.store(next, Ordering::Relaxed);
                    pacing = Some(next);
                }
                if let (Some(sink), Some(stats)) = (&sink, &stats) {
                    sample.queue = *stats.lock().unwrap();
                    sample.queue.pacing_kbps = pacing;
                    sink(sample);
                }
            }));
        }
        result
    }
    pub(crate) fn pacer(&self) -> Pacer {
        let mut pacer = Pacer::new(self.vpn_rate_mbps);
        pacer.dynamic = self.dynamic.clone();
        pacer
    }
    pub(crate) fn start(&self) -> Option<std::time::Instant> {
        self.stats.as_ref().map(|_| std::time::Instant::now())
    }
    pub(crate) fn submitted(&self, started: Option<std::time::Instant>) {
        if let (Some(stats), Some(started)) = (&self.stats, started) {
            let us = started.elapsed().as_micros() as u64;
            let mut stats = stats.lock().unwrap();
            stats.submissions += 1;
            stats.submission_wait_us += us;
            stats.max_submission_wait_us = stats.max_submission_wait_us.max(us);
        }
    }
    pub(crate) fn record_drop(&self) {
        if let Some(stats) = &self.stats {
            stats.lock().unwrap().flow_drops += 1;
        }
    }
    pub(crate) fn record_flow_wait(&self, wait: std::time::Duration) {
        if let Some(stats) = &self.stats {
            let mut stats = stats.lock().unwrap();
            stats.scheduled_packets += 1;
            stats.flow_wait_us += wait.as_micros() as u64;
        }
    }
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn pacing_limits_continuous_bursts_without_banking_idle_time() {
        let mut p = Pacer::new(NonZeroU32::new(8));
        for _ in 0..2 {
            let start = tokio::time::Instant::now();
            for _ in 0..100 {
                p.wait(1000).await;
            }
            assert!(
                (Duration::from_millis(97)..=Duration::from_millis(102)).contains(&start.elapsed())
            );
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        let start = tokio::time::Instant::now();
        let mut unrestricted = Pacer::new(None);
        for _ in 0..100 {
            unrestricted.wait(16000).await;
        }
        assert!(start.elapsed().is_zero());
    }

    #[test]
    fn monitors_are_per_connection_and_opt_in() {
        let mut config = TransportConfig::default();
        assert!(PacketPolicy::new(&mut config).start().is_none());
        config.on_sample = Some(Arc::new(|_| {}));
        let one = PacketPolicy::new(&mut config.clone());
        let two = PacketPolicy::new(&mut config);
        one.record_drop();
        one.record_flow_wait(Duration::from_micros(123));
        one.submitted(one.start());
        let first = *one.stats.unwrap().lock().unwrap();
        assert_eq!(first.flow_wait_us, 123);
        assert_eq!(first.submissions, 1);
        assert_eq!(first.flow_drops, 1);
        assert_eq!(two.stats.unwrap().lock().unwrap().flow_drops, 0);
    }
}
