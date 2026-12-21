# Dynamic link experiments · 2026-12-21

The experiments used two disposable Linux network namespaces with real TUN
devices, MTU 1280 and a 500-packet TUN queue. Both endpoints used the same
release build. Receiver-side IFB/netem on the outer veth interfaces changed
the link while one TCP download stayed open inside CONNECT-IP. The benchmark
checked complete 64 KiB frames and issued sequential 1 KiB requests on new
TCP connections. The standard profile was `throughput`. Both endpoints in the
adaptive runs used `--queue adaptive` with no explicit rate. H3 used CUBIC.

## Changes in link capacity

Each transport/profile combination ran three times at 80 ms RTT without
injected loss. The first two seconds were warmup. Each following phase
lasted eight seconds. Values are the median of the three per-phase goodput
values and the median of available per-run request medians. The counts
combine all three runs. Each pair shows throughput profile → adaptive profile.

| Transport | Link Mbit/s | Download Mbit/s | Short request ms | Successes | Failures |
| --- | ---: | ---: | ---: | ---: | ---: |
| H2 | 100 | 89.8 → 78.4 | 464 → 188 | 38 → 62 | 0 → 0 |
| H2 | 10 | 10.2 → 9.1 | 3578 → 390 | 7 → 34 | 0 → 0 |
| H2 | 50 | 40.6 → 32.6 | 875 → 163 | 19 → 62 | 1 → 0 |
| H2 | 3 | 2.6 → 2.3 | 3612 → 758 | 1 → 19 | 4 → 0 |
| H3 | 100 | 90.0 → 80.6 | 464 → 182 | 44 → 64 | 0 → 0 |
| H3 | 10 | 11.1 → 8.6 | 3581 → 396 | 6 → 31 | 0 → 0 |
| H3 | 50 | 37.1 → 31.6 | 883 → 162 | 18 → 66 | 0 → 0 |
| H3 | 3 | 4.7 → 2.6 | — → 208 | 0 → 42 | 6 → 0 |

The 3 Mbit/s baseline has only one successful H2 request and no successful
H3 request. Timeouts are excluded from latency and included in failure counts.
The largest buffer held 1000 outer packets per direction. Changing the qdisc
in place preserves queued data. The steps took roughly 30–60 ms to apply on
both sides. Bytes already in flight and frames completed across a boundary
can make short-window goodput exceed the new rate, especially after a cut.
These measurements describe the transition and do not estimate steady-state
capacity. Parallel trials and other builds shared the CPU.

## Changes in bandwidth, RTT and loss together

One exploratory run per combination used the following stages. Each cell
shows measured download Mbit/s and median successful request latency in ms.
A dash indicates no successful probes during that phase.

| Mbit/s · RTT ms · loss per direction | H2 throughput | H2 adaptive | H3 throughput | H3 adaptive |
| --- | --- | --- | --- | --- |
| 50 · 50 · 0% | 45.4 / 797 | 40.3 / 139 | 45.0 / 642 | 42.1 / 108 |
| 10 · 150 · 0.1% | 9.0 / 4142 | 4.6 / 635 | 10.9 / 3815 | 7.2 / 322 |
| 50 · 80 · 0% | 12.1 / 2720 | 14.0 / 332 | 37.3 / 815 | 17.0 / 161 |
| 5 · 100 · 1% | 2.4 / — | 1.4 / 1489 | 5.4 / 4803 | 2.6 / 236 |

Adaptive pacing traded bulk speed for faster responses on most phases. It
could be slow to ramp back up. H2 still stalled under loss. These short runs
do not justify changing defaults or inferring availability on a particular
operator. No external server, phone, OS resolver or filtering device was tested.

## Asymmetric check

An additional iperf3 trial at 60 ms RTT used a 5 Mbit/s uplink and 20 Mbit/s
downlink with adaptive pacing on both endpoints. H2 delivered 4.23 Mbit/s up
and 16.95 Mbit/s down. H3 delivered 4.31 and 14.15 Mbit/s respectively.
These were separate directions, six measured seconds each after two seconds
of warmup. They demonstrate that a single static rate was not imposed across
the two directions.

## Reproduction

Use the same setup as [the transport benchmarks](TRANSPORT-TUNING.md).
Freeze a release binary with the h3 feature. Each invocation needs its own
output directory.

```sh
uv run --no-project tests/bench_local.py --binary "$BINARY" --output "$OUTPUT" \
  --workload mixed --directions download --seconds 32 --repeats 1 \
  --transport-stats --queue adaptive --skip-direct --disable-offloads \
  --netem-placement ingress --netem-limit 1000 --seed 9901 \
  --stages 100:80:0 10:80:0 50:80:0 3:80:0
```

Append `--h3` for QUIC, use `--queue throughput` for the baseline and
replace the stages with `50:50:0 10:150:0.1 50:80:0 5:100:1` for the second
experiment. Each stage specifies rate, RTT and loss percentage. The harness
uses the receiver's monotonic start marker, records transition completion times,
counts probes by their start time and records one-second goodput bins.
Inspect `summary.json` for the stage results, binary hash and namespace cleanup.

For failover testing run `uv run --no-project tests/vpn_netns.py --auto --routed
--queue adaptive`. With the local dual listener, blocking large outbound UDP
datagrams caused H3 to switch to H2. Destroying the test namespace's outer
TCP socket then triggered H3 recovery. SIGHUP triggered selection again.
The original client remained alive and owned its TUN across all three changes.
After restarting the client with a dead primary endpoint and blocked UDP,
the alternate address worked over H2. These checks do not guarantee uninterrupted
application flows.
