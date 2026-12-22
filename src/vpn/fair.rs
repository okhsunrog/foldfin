//! Optional bounded round-robin at packet-device ingress. Preserve order within
//! each flow. Limit read-ahead so a constantly ready device cannot starve IO.
use crate::{packet::PacketRecv, transport::PacketPolicy};
use bytes::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::IpAddr,
    task::{Context, Poll},
    time::{Duration, Instant},
};

type Key = (IpAddr, IpAddr, u8, u32);
const LIMIT: usize = 512;
const BURST: usize = 32;
const FLOW_TARGET: usize = 128;
const SIGNAL_INTERVAL: Duration = Duration::from_millis(100);
const TARGET_DELAY: Duration = Duration::from_millis(60);

// Scheduling only. The bridge still validates addresses, routes and assignments.
// Group IP fragments and IPv6 extension chains by address and protocol.
fn flow(p: &[u8]) -> Option<Key> {
    let (src, dst) = super::addresses(p)?;
    let (proto, offset, fragmented) = if src.is_ipv4() {
        (
            p[9],
            usize::from(p[0] & 15) * 4,
            p[6] & 0x3f != 0 || p[7] != 0,
        )
    } else {
        (p[6], 40, false)
    };
    let ports = if !fragmented && matches!(proto, 6 | 17) && p.len() >= offset + 4 {
        u32::from_be_bytes(p[offset..offset + 4].try_into().unwrap())
    } else {
        0
    };
    Some((src, dst, proto, ports))
}

struct Packet {
    bytes: Bytes,
    since: Instant,
}

#[derive(Default)]
struct Flow {
    packets: VecDeque<Packet>,
    last_drop: Option<Instant>,
}

#[derive(Default)]
struct Queues {
    adaptive: bool,
    flows: HashMap<Key, Flow>,
    ready: VecDeque<Key>,
    len: usize,
}

impl Queues {
    /// At the hard bound keep looking ahead for sparse traffic. Tail-drop
    /// from the longest queue, never remove a flow's only outstanding packet.
    fn make_room(&mut self, key: Key) -> bool {
        if self.len < LIMIT {
            return true;
        }
        let incoming = self.flows.get(&key).map_or(0, |f| f.packets.len());
        if incoming >= LIMIT / 2 {
            return false;
        }
        let Some(longest) = self.flows.values_mut().max_by_key(|f| f.packets.len()) else {
            return false;
        };
        if longest.packets.len() <= incoming.max(1) {
            return false;
        }
        longest.packets.pop_back();
        self.len -= 1;
        true
    }
    fn push(&mut self, key: Key, data: &[u8], now: Instant) -> bool {
        let flow = self.flows.entry(key).or_default();
        let queue = &mut flow.packets;
        // Signal persistent congestion to bulk senders. Don't drop a fresh
        // burst solely because the application supplied it all in one poll.
        // Allow the sender to react before signalling the same queue again.
        // Adaptive senders already back off on outer congestion. Repeated
        // simultaneous inner TCP reductions can starve subsequent rate probes.
        let (depth, interval) = if self.adaptive {
            (256, Duration::from_millis(500))
        } else {
            (FLOW_TARGET, SIGNAL_INTERVAL)
        };
        if queue.len() >= depth
            && now.duration_since(queue[0].since) >= TARGET_DELAY
            && flow
                .last_drop
                .is_none_or(|last| now.duration_since(last) >= interval)
        {
            flow.last_drop = Some(now);
            return false;
        }
        if queue.is_empty() {
            self.ready.push_back(key);
        }
        queue.push_back(Packet {
            bytes: Bytes::copy_from_slice(data),
            since: now,
        });
        self.len += 1;
        true
    }
    fn pop(&mut self) -> Option<Packet> {
        let key = self.ready.pop_front()?;
        let queue = &mut self.flows.get_mut(&key).unwrap().packets;
        let packet = queue.pop_front().unwrap();
        if queue.is_empty() {
            self.flows.remove(&key);
        } else {
            self.ready.push_back(key);
        }
        self.len -= 1;
        Some(packet)
    }
}

struct Reader {
    inner: Box<dyn PacketRecv>,
    policy: PacketPolicy,
    queues: Queues,
    eof: bool,
}

pub(super) fn wrap(inner: Box<dyn PacketRecv>, policy: &PacketPolicy) -> Box<dyn PacketRecv> {
    Box::new(Reader {
        inner,
        policy: policy.clone(),
        queues: Queues {
            adaptive: policy.queue == crate::transport::QueuePolicy::Adaptive,
            ..Default::default()
        },
        eof: false,
    })
}

impl Reader {
    // The bridge always provides a 65536-byte IO buffer.
    fn take(&mut self, buf: &mut [u8]) -> Option<usize> {
        let packet = self.queues.pop()?;
        self.policy.record_flow_wait(packet.since.elapsed());
        let n = packet.bytes.len();
        buf[..n].copy_from_slice(&packet.bytes);
        Some(n)
    }
}

impl PacketRecv for Reader {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        for _ in 0..BURST {
            if self.eof || (self.queues.adaptive && self.queues.len >= LIMIT) {
                break;
            }
            let n = match self.inner.poll_recv(cx, buf)? {
                Poll::Ready(0) => {
                    self.eof = true;
                    break;
                }
                Poll::Ready(n) => n,
                Poll::Pending => break,
            };
            let Some(key) = flow(&buf[..n]) else {
                // Keep invalid and oversize handling in the common bridge.
                return Poll::Ready(Ok(n));
            };
            if self.queues.len >= LIMIT {
                self.policy.record_drop();
                if !self.queues.make_room(key) {
                    continue;
                }
            }
            if !self.queues.push(key, &buf[..n], Instant::now()) {
                self.policy.record_drop();
            }
        }
        if let Some(n) = self.take(buf) {
            Poll::Ready(Ok(n))
        } else if self.eof {
            Poll::Ready(Ok(0))
        } else {
            Poll::Pending
        }
    }
    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(self.take(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(port: u16, id: u8) -> Vec<u8> {
        let mut b = vec![0; 28];
        b[0] = 0x45;
        b[3] = 28;
        b[9] = 17;
        b[12..16].copy_from_slice(&[192, 0, 2, 1]);
        b[16..20].copy_from_slice(&[192, 0, 2, 2]);
        b[20..22].copy_from_slice(&port.to_be_bytes());
        b[27] = id;
        b
    }

    #[test]
    fn sparse_flow_overtakes_bulk_without_reordering_within_flows() {
        let mut q = Queues::default();
        let now = Instant::now();
        for (port, id) in [(1, 1), (1, 2), (1, 3), (2, 4), (2, 5)] {
            let packet = packet(port, id);
            assert!(q.push(flow(&packet).unwrap(), &packet, now));
        }
        let ids: Vec<_> = std::iter::from_fn(|| q.pop().map(|p| p.bytes[27])).collect();
        assert_eq!(ids, [1, 4, 2, 5, 3]);
        assert!(q.flows.is_empty());
        assert_eq!(q.len, 0);
    }

    #[test]
    fn only_congested_flow_loses_new_arrivals() {
        let mut q = Queues::default();
        let now = Instant::now();
        let data = packet(53, 1);
        let key = flow(&data).unwrap();
        for _ in 0..FLOW_TARGET + 1 {
            assert!(q.push(key, &data, now));
        }
        assert!(!q.push(key, &data, now + TARGET_DELAY));
        assert!(q.push(key, &data, now + TARGET_DELAY));
        assert!(!q.push(key, &data, now + TARGET_DELAY + SIGNAL_INTERVAL));
        let other = packet(123, 2);
        assert!(q.push(flow(&other).unwrap(), &other, now + TARGET_DELAY));
        assert_eq!(q.len, FLOW_TARGET + 3);
    }

    #[test]
    fn sparse_flow_enters_a_full_queue_without_growing_or_reordering_it() {
        let now = Instant::now();
        let mut q = Queues::default();
        let bulk = packet(1, 1);
        let key = flow(&bulk).unwrap();
        for _ in 0..LIMIT {
            assert!(q.push(key, &bulk, now));
        }
        assert!(!q.make_room(key));
        let sparse = packet(2, 42);
        let key2 = flow(&sparse).unwrap();
        assert!(q.make_room(key2));
        assert!(q.push(key2, &sparse, now));
        assert_eq!(q.len, LIMIT);
        assert_eq!(q.pop().unwrap().bytes[27], 1);
        assert_eq!(q.pop().unwrap().bytes[27], 42);
        assert_eq!(q.ready.len(), 1);
    }
    #[test]
    fn fragments_and_extension_headers_are_not_parsed_as_ports() {
        let mut p = packet(123, 1);
        p[6] = 0x20;
        assert_eq!(flow(&p).unwrap().3, 0);
        p[6] = 0;
        p[7] = 1;
        assert_eq!(flow(&p).unwrap().3, 0);
        let mut ipv6 = vec![0; 48];
        ipv6[0] = 0x60;
        ipv6[5] = 8;
        ipv6[6] = 44;
        ipv6[40] = 17;
        assert_eq!(flow(&ipv6).unwrap().3, 0);
        ipv6[6] = 17;
        assert_ne!(flow(&ipv6).unwrap().3, 0);
        assert_eq!(flow(&ipv6[..42]), None);
    }
}
