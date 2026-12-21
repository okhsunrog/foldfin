//! Sender-side pacing above the carrier congestion controller. Feedback is
//! local to one direction and is reset when a new carrier is attached.
use super::{TransportDetail, TransportStats};
use std::time::Instant;

pub(super) const START_KBPS: u64 = 16_000;
const FLOOR: u64 = 500;
const MAX: u64 = 10_000_000;

struct Sample {
    time: Instant,
    bytes: u64,
    losses: u64,
}

#[derive(Default)]
pub(super) struct Controller {
    previous: Option<Sample>,
    // Last rate at which congestion was observed. Probe more slowly near it.
    high: Option<u64>,
    idle: u32,
    hold: u8,
    drain_floor: u64,
    congested_ticks: u32,
    base_us: u64,
}

impl Controller {
    pub(super) fn update(
        &mut self,
        now: Instant,
        s: &TransportStats,
        rate: u64,
        ceiling: u64,
    ) -> u64 {
        let (bytes, losses) = match s.detail {
            TransportDetail::H2 {
                acked_bytes,
                retransmissions,
                ..
            } => (acked_bytes, retransmissions.into()),
            #[cfg(feature = "h3")]
            TransportDetail::H3 { lost_packets, .. } => (s.tx_bytes, lost_packets),
        };
        let next = Sample {
            time: now,
            bytes,
            losses,
        };
        let Some(prev) = self.previous.replace(next) else {
            return rate;
        };
        let us = now.saturating_duration_since(prev.time).as_micros() as u64;
        if us == 0 {
            return rate;
        }
        // TCP reports acknowledged bytes. QUIC exposes outgoing UDP bytes,
        // so its rate estimate needs corroboration from RTT and local backlog.
        let sent = bytes.saturating_sub(prev.bytes);
        let kbps = sent.saturating_mul(8000) / us;
        if sent < 4096 && s.queued_bytes < 4096 {
            self.idle = self.idle.saturating_add(1);
            if self.idle >= 20 {
                self.high = None;
                self.hold = 0;
                self.congested_ticks = 0;
                self.base_us = 0;
                return START_KBPS.min(ceiling);
            }
            return rate;
        }
        self.idle = 0;
        let base = s.min_rtt_us.max(1).max(self.base_us);
        let excess = s.rtt_us.saturating_sub(base);
        let target = (base / 4).clamp(25_000, 60_000);
        let busy = kbps >= rate * 7 / 10;
        let backlog = s.queued_bytes > 32 * 1024;
        let congested = excess > target || (backlog && losses > prev.losses);
        let mut result = rate;
        if congested {
            self.congested_ticks += 1;
            self.hold = 2;
            // A long queue keeps the previous RTT high after a cut. Avoid
            // repeatedly halving below the observed delivery rate as it drains.
            if self.congested_ticks <= 4 {
                self.drain_floor = (kbps * 76 / 100).min(rate * 9 / 10);
            }
            let limit = kbps.max(FLOOR).min(rate);
            self.high = Some(limit);
            let factor = if excess > target * 3 { 60 } else { 88 };
            result = (rate * factor / 100)
                .min(limit * 9 / 10)
                .max(self.drain_floor.min(rate));
            // A persistent baseline change (e.g. mobile handover) must not
            // pin the rate to its minimum forever.
            if self.congested_ticks >= 12 && !backlog && losses == prev.losses {
                self.base_us = s.rtt_us.saturating_sub(target / 2);
                self.congested_ticks = 0;
            }
        } else {
            self.congested_ticks = 0;
            self.base_us = self.base_us.min(s.rtt_us);
            if self.hold > 0 {
                self.hold -= 1;
            } else if busy && excess < target * 3 / 4 {
                result = match self.high {
                    Some(high) if rate >= high * 8 / 10 => {
                        if rate > high * 12 / 10 {
                            self.high = None;
                        }
                        rate + (rate / 16).max(125)
                    }
                    _ => rate + rate / 3,
                };
            }
        }
        result.clamp(FLOOR, ceiling.min(MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn growth_congestion_idle_and_ceiling() {
        let mut controller = Controller::default();
        let mut time = Instant::now();
        let mut acked = 0;
        let mut rate = START_KBPS;
        let mut tick = |kbps: u64, rtt_us: u64| {
            time += Duration::from_millis(250);
            acked += kbps * 250 / 8;
            let sample = TransportStats {
                connection: 1,
                rtt_us,
                min_rtt_us: 50_000,
                cwnd_bytes: 65536,
                path_mtu: 1500,
                queued_bytes: 0,
                tx_bytes: acked,
                rx_bytes: 0,
                queue: Default::default(),
                detail: TransportDetail::H2 {
                    acked_bytes: acked,
                    rtt_var_us: 0,
                    retransmissions: 0,
                    unacked_segments: 1,
                },
            };
            rate = controller.update(time, &sample, rate, 20_000);
            rate
        };
        tick(8000, 50_000);
        for _ in 0..5 {
            tick(20000, 50_000);
        }
        assert_eq!(tick(20000, 50_000), 20000);
        assert!(tick(3000, 200_000) < 12000);
        for _ in 0..10 {
            tick(500, 200_000);
        }
        assert_eq!(tick(500, 200_000), FLOOR);
        // With stable higher propagation delay the old minimum is stale.
        for _ in 0..6 {
            tick(1000, 200_000);
        }
        assert!(tick(1000, 200_000) > FLOOR);
        for _ in 0..20 {
            tick(0, 200_000);
        }
        assert_eq!(tick(0, 200_000), START_KBPS);
    }
}
