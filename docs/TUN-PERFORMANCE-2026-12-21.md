# Local Foldfin performance and recovery checks

## Scope

Compared the release CLI at `4e9b497` with the revised engine at `6a98476` on Linux 7.3.7
using two disposable network namespaces, real TUN devices at MTU 1280, TLS,
one TCP flow and no configured packet loss. For delayed runs, each receive
path used 50 ms of IFB/netem delay. TCP send autotuning was capped at 32 MiB
inside the namespaces. No host routes, resolver settings or global sysctls
were changed. Neither the VPS nor a physical mobile connection was involved.

The machine was shared with other builds. The trials are short and noisy.
Some trials overlapped with validation work or a separate namespace benchmark.
The numbers describe application goodput, in decimal Mbit/s, for this workload.
They cannot establish a WAN speed, a minimum throughput or resistance to filtering.
Upload runs from client to server. Download runs in the opposite direction.

## CLI and TUN

Without added delay, with a 10,000-packet TUN queue, the medians of three runs
per build were as follows. Each run used two seconds of warmup and five seconds
of measurement. Baseline runs preceded the new build.

| Transport | Direction | Baseline | Revised |
| --- | --- | ---: | ---: |
| H2 | Upload | 1125.8 | 1623.7 |
| H2 | Download | 1194.3 | 1298.7 |
| H3 | Upload | 201.1 | 659.1 |
| H3 | Download | 126.4 | 675.7 |

With 100 ms RTT and a 500-packet TUN queue, we used four seconds of warmup and
six seconds of measurement. Each row shows both trials in chronological order
within a build. The order across builds was baseline, revised, revised, baseline.

| Transport | Direction | Baseline | Revised |
| --- | --- | ---: | ---: |
| H2 | Upload | 173.8 / 70.6 | 616.9 / 1063.1 |
| H2 | Download | 121.1 / 71.0 | 484.4 / 501.9 |
| H3 | Upload | 28.8 / 37.1 | 83.7 / 148.9 |
| H3 | Download | 26.1 / 131.1 | 98.0 / 200.6 |

The H3 download ranges overlap. Individual trials can be slower on the
revised build. The H3 result includes the CLI's UDP buffer requests. A host
using the library can request the same policy with `h3_transport::tune_udp_socket`.

The two H2 runs on the baseline recorded 3380 and 5852 total TUN TX drops
across both interfaces. The revised runs recorded one each. These counters
cover setup and both transfer directions. They do not include all possible
losses at other layers.

### Linux backpressure

The driver advertised `0x71f3` via `TUNGETFEATURES`. The named TUN adapter
requests [IFF_BACKPRESSURE](https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_tun.h)
only when supported. This allows [the driver](https://github.com/torvalds/linux/blob/master/drivers/net/tun.c)
to stop a full transmit queue when a queueing discipline is present. The test
used fq_codel. The adapter neither installs a qdisc nor changes the queue length.
Older kernels use the existing flags. Passing an already-open FD does not
reconfigure it.

A separate H2 upload comparison at 100 ms RTT with 500 queue entries used
the revised packet engine before and after enabling driver backpressure.
The two earlier-engine trials delivered 235.6 and 201.7 Mbit/s with 338 and
294 client TUN TX drops. The two trials with backpressure delivered 1392.0
and 1376.7 Mbit/s with zero client TUN TX drops. Other builds and tests were
running concurrently. The drop counters are more instructive than a speed
ratio on this host.

### Long queues and variability

A separate 100 ms series used 10,000 queue entries, 5 s warmup and 8 s per
direction. The intermediate build already included the H2 batching, receive
credit and H3 datagram changes. It preceded the Linux backpressure change.
Medians across three interleaved trials show why the short no-delay results
alone would be insufficient.

| Transport | Direction | Baseline | Intermediate |
| --- | --- | ---: | ---: |
| H2 | Upload | 666.6 | 626.1 |
| H2 | Download | 816.8 | 636.1 |
| H3 | Upload | 194.6 | 703.7 |
| H3 | Download | 39.5 | 321.5 |

We repeated the long-queue H2 case on the final build with driver
backpressure enabled. The uploads measured 1134.3, 1410.6 and 1245.7 Mbit/s
(median 1245.7). The downloads measured 1343.1, 1375.0 and 1374.8 Mbit/s
(median 1374.8). This last series ran separately after the paired comparisons.
Background work varied, so the differences cannot be assigned solely to the
driver flag. We did not repeat the long-queue H3 case with that final flag.

## Isolated diagnostics

On a loopback TCP relay with 50 ms delay each way we connected five H2
clients, kept the others idle, then timed 1 MiB over an established CONNECT.
Timing ends when the destination receives the last byte. The fifth connection
took about 1.69 s on the baseline. Three revised runs took 55–59 ms. Opening
the stream, TLS and the final return trip are outside the window. The test
also measures a new stream after the first client disconnects. The deterministic
credit tests model all 128 connections and release to a waiter. Only one
authorized connection can reach the largest window at a time. The smaller
tiers may limit other simultaneous uploads at high bandwidth-delay products.
This workload does not establish equal throughput for multiple busy clients.

In the in-memory router benchmark each trial dispatches 131,072 synthetic
28-byte packets in batches of one per peer. A receiver checks the destination
of every packet. At 128 peers the median over five alternating runs went from
0.19 to 1.46 million packets/s. At 16 peers the medians were 1.04 and 1.66
million packets/s. At one peer both were about 0.49 million packets/s. The
benchmark includes channel and allocation costs and excludes kernel IO, TLS
and QUIC. It measures route lookup and delivery on the intermediate build.

The datagram regression establishes H3 through a loopback UDP relay. It loses
one large packet, verifies retry, then discards upstream UDP datagrams over
1000 bytes. Small IP packets continue to arrive. Repeated failed full-size
checks terminate the tunnel with a retryable error. This models partial loss
on an established connection without attributing it to any specific equipment.
The extra round trip on setup and periodic full-size datagrams can affect
latency, idle traffic and battery use. Their impact on a physical mobile network
remains unmeasured.

## Reproduction

Build with `cargo build --release --locked --features h3 --bin foldfin`.
Freeze each binary before changing revision. Use the updated benchmark driver
for both versions. Set TMPDIR to a disk-backed diagnostic directory and choose
a new output directory per run. The namespace harness requires passwordless
sudo for its isolated network operations.

```sh
cargo test --release --locked --features h3 --test library performance \
  -- --ignored --nocapture --test-threads=1
uv run --no-project tests/bench_local.py --binary "$BINARY" --output "$OUTPUT" \
  --skip-direct --workload iperf --rtt-ms 100 --netem-placement ingress \
  --tcp-wmem-max 33554432 --tun-queue 500 --omit 4 --seconds 6 --repeats 1
```

Append `--h3` for QUIC. For the no-delay series use `--rtt-ms 0 --tun-queue
10000 --omit 2 --seconds 5 --repeats 3`. The longer series uses `--rtt-ms 100
--tun-queue 10000 --omit 5 --seconds 8`. Inspect the binary digest, per-trial
JSON, link counters and cleanup flag with each result. The updated driver
saves the final TUN link counters even without packet capture. Early runs
used a temporary driver with the same workload and timing but no link dump. Run the two opt-in
Rust measurements on a checkout containing the updated test harness.
