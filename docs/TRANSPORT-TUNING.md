# Transport measurements and queue tuning

Foldfin retains CUBIC for QUIC, the host TCP congestion controller for H2,
and the throughput queue profile. The default does not set a rate or run a
statistics timer. Socket protection and binding remain the host's responsibility.

## Options

Use these flags after the `client` or `server` subcommand. They affect the
local sender. To change download behavior, configure the server. The settings
do not change authentication, capsule negotiation or the packet format.

| Option | Behavior |
| --- | --- |
| `--quic-cc cubic` or `--quic-cc bbr` | Select a Quinn controller for H3. Requires the h3 feature and `client --transport h3` or `server --h3`. BBR is experimental. |
| `--queue throughput` | Retain 64 outbound H2 batches and the h2 crate's send buffer. Bound the QUIC datagram send queue to 64 KiB. |
| `--queue responsive` | Four H2 batches, a 64 KiB H2 send buffer target, 64 KiB TCP_NOTSENT_LOWAT on Linux and a 64 KiB QUIC datagram send queue. |
| `--queue fair` | Use the smaller transport buffers, one H2 batch and a bounded per-flow scheduler on CONNECT-IP. TCP proxy streams only get the buffer settings. |
| `--queue adaptive` | [Feedback-based VPN pacing](ADAPTIVE-TRANSPORT.md) with fair scheduling. The optional rate sets a ceiling. |
| `--vpn-rate-mbps N` | Pace each outbound VPN tunnel at a positive integer target in decimal Mbit/s. Requires `--tun`. |
| `--transport-stats` | Emit a JSON record after the `foldfin_transport` marker in the info log every 500 ms per connection or 250 ms for adaptive pacing. |

For example, on a measured 20 Mbit/s downlink, try adding
`--queue fair --vpn-rate-mbps 18 --transport-stats` to the server command.
Retest before using this on a shared node. A fixed target above the true
bottleneck can leave a queue in the network. A target below it gives up some
throughput. Each session has its own clock, so this setting does not cap total
node traffic. It is unsuitable for billing or access enforcement.

The pacer accounts for IP bytes on H3 and encoded batch lengths on H2, with
a 2 ms scheduling allowance. One packet or batch can exceed this allowance.
Control messages and transport overhead are outside this accounting.
Use the adaptive profile to adjust the pacing target as the link changes.

The fair scheduler reads at most 32 packets per poll and stores at most 512
packets per tunnel. It serves one packet at a time from each active flow.
Unfragmented TCP and UDP use source and destination addresses and ports.
Fragments, IPv6 extension chains and other protocols use a coarser grouping
by addresses and outer IP protocol. Packets within each group retain FIFO
order. The bridge still enforces address policy, MTU and negotiated routes.
A flow with at least 128 packets and a head packet at least 60 ms old can lose
one new arrival per 100 ms to signal congestion. At the hard limit Fair continues its bounded look-ahead. It sheds a
tail packet from the longest competing backlog for a smaller flow, or
drops the arrival if there is no suitable victim. Adaptive retains
backpressure at its aggregate limit. This policy adds memory and CPU work and can drop UDP
as well as TCP. It does not remove H2 head-of-line blocking.

## Library

`TransportConfig` is independent of credentials and network policy. The
existing constructors use defaults. Use `client::Client::connect_over_with_config`
or `h3_client::Client::connect_over_with_config` with the additional final
argument, and `server.with_transport_config(config)` before starting listeners.
Clones retain shared admission and credit accounting. A new configuration on
one clone affects only new listeners using that clone.

```rust
use foldfin::transport::{QueuePolicy, TransportConfig};
use std::sync::Arc;

let policy = TransportConfig {
    queue: QueuePolicy::Fair,
    vpn_rate_mbps: std::num::NonZeroU32::new(18),
    on_sample: Some(Arc::new(|sample| {
        // Hand off to a bounded, nonblocking metrics sink.
        let _rtt = sample.rtt_us;
    })),
    ..Default::default()
};
```

The callback executes on the driver task and must return promptly. Sampling
owns no detached task. TCP sampling duplicates the descriptor for the lifetime
of the driver only when requested. A clone failure leaves the carrier usable.
TCP_INFO is supported on Linux GNU and musl with a sufficiently long kernel
record. Other platforms can still use QUIC statistics. Unsupported TCP metrics
produce no sample. Raw path statistics contain no peer addresses or user data.

| Field | H2 | H3 |
| --- | --- | --- |
| `connection` | Process-local sample ID | Process-local sample ID |
| `rtt_us`, `min_rtt_us`, `cwnd_bytes` | Kernel RTT and minimum, congestion window times send MSS | Quinn path statistics |
| `path_mtu` | IP path MTU | Maximum UDP payload, before QUIC overhead |
| `queued_bytes` | TCP bytes not yet sent | Outgoing DATAGRAM buffer occupancy including metadata, relative to empty capacity |
| `tx_bytes`, `rx_bytes` | TCP data, including retransmitted send bytes | UDP payload bytes |
| Protocol-specific fields | RTT variation, total retransmissions and unacknowledged segments | Controller, sent and lost packets, congestion events and detected black holes |

`queue` contains cumulative totals for the connection. Divide
`submission_wait_us` by `submissions` for mean time from H2 batch enqueue
through local transport acceptance, including pacing. On H3 the time
starts at the first suspension of the pacer or datagram sender. An immediate
submission adds zero wait and requires no timer reads for this measurement.
`max_submission_wait_us` records the largest such interval. Divide
`flow_wait_us` by `scheduled_packets` for mean residence in the fair scheduler.
Skip zero denominators. `flow_drops` counts congestion signals at that scheduler.
Local H3 receive counters distinguish invalid input (`h3_invalid_drops`),
byte or channel limits (`h3_queue_drops`) and excessive queue residence
(`h3_stale_drops`). They are independent of outbound QUIC loss. Each counter
is read independently, so a sample can straddle a concurrent submission.
These times exclude subsequent kernel queues, network transit and acknowledgments.
`Session::reconnects()` counts confirmed replacement carriers and excludes the
first successful attachment, failed attempts and same-carrier reconfiguration.

## Reproduction

Build a release binary with `cargo build --locked --release --features h3 --bin foldfin`
and freeze it outside the build tree. Set TMPDIR to a disk-backed directory.
The existing namespace harness requires Linux, sudo, iproute2 including netem
seed support, IFB, ethtool, OpenSSL, Python and uv. Run on an isolated machine
for capacity measurements. Start with one worker. Higher `--jobs` values
overlap independent namespaces and share CPU.

```sh
uv run --no-project tests/bench_matrix.py --binary "$BINARY" \
  --output "$TMPDIR/carriers" --seconds 5 --stress
uv run --no-project tests/bench_matrix.py --binary "$BINARY" \
  --output "$TMPDIR/queues" --rtt 100 --loss 0 --seconds 10 --repeats 3 \
  --rate 20 --pace 18 --profile throughput paced-fair --seed 4501
```

For four simultaneous downloads use `--flows 4 --seed 7802`. For random
loss use `--loss 1 --seed 4503`. Select a fresh output directory per run.
The full sweep covers RTT 50/100/200/300 ms and 0/0.1/1/3/5 percent loss per
direction. `--stress` adds a Gilbert-Elliott loss model with four-packet mean
bad runs and a separate asymmetric path. Each case starts a fresh tunnel.
The same seed sets independent directional loss streams for each comparison
block. Differences in packet counts prevent identical loss replay.

The driver writes the plan and binary hash, per-trial logs, received goodput,
latency samples, failures, transport snapshots and cleanup status. The summary
reports median goodput across successful trials, pooled successful request
latencies and separate error counts. It suppresses p95 below 20 successful
requests. Each request opens a fresh TCP connection and reads 1 KiB alongside
the bulk transfers. Sequential probing makes the number of successful requests
sensitive to latency. The first two seconds are excluded from application
statistics. Transport samples span the whole trial including warmup.
