# Mixed traffic measurements · 2026-12-21

These are local release tests of Foldfin using real Linux TUN devices and
a controlled link. No remote endpoints or other VPNs were used. The tests
ran on a shared machine with concurrent builds. Each matrix used three
workers and isolated network namespaces. Some matrices overlapped.
Small differences in throughput are inconclusive.

## Default settings

A short iperf3 check compared the original `053c9e2` binary with the updated
engine on a 50 Mbit/s link at 50 ms RTT. We ran one five-second measurement
per direction after a two-second warmup, with telemetry disabled.

| Transport | Original upload / download | Updated upload / download |
| --- | ---: | ---: |
| H2 | 45.53 / 45.51 | 45.50 / 45.51 |
| H3 | 45.00 / 44.88 | 45.00 / 45.09 |

All values are Mbit/s. Both builds reached similar goodput on this capped
path. This test cannot rule out a difference at higher link rates.

## Latency under load

The link was limited to 20 Mbit/s with a simulated RTT of 100 ms. The
throughput profile kept the default settings. The paced-fair profile used
`--queue fair --vpn-rate-mbps 18` at both endpoints. We used a TUN queue
length of 500, disabled outer offloads and applied receiver-side netem.
Transfers ran for ten measured seconds after two seconds of warmup. Each
row summarizes three trials per profile. Rates are median aggregate bulk
goodput in decimal Mbit/s. Latencies are pooled successful request p50 / p95
in milliseconds, including TCP setup and a 1 KiB response. A dash means too
few samples. Counts are successes / failures, excluding warmup. Probes were
sequential, so shorter latencies also allowed more requests to complete.

| Bulk flows | Loss | Carrier | Default Mbit/s | Paced fair Mbit/s | Default ms | Paced fair ms | Default counts | Paced fair counts |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0% | H2 | 18.19 | 17.09 | 1091 / 1606 | 267 / 282 | 24 / 0 | 66 / 0 |
| 1 | 0% | H3 CUBIC | 18.04 | 16.31 | 831 / 1221 | 211 / 225 | 30 / 0 | 74 / 0 |
| 1 | 0% | H3 BBR | 17.98 | 16.67 | 1035 / 1552 | 210 / 220 | 26 / 0 | 75 / 0 |
| 4 | 0% | H2 | 18.19 | 17.14 | 1052 / 2012 | 268 / 329 | 24 / 0 | 66 / 0 |
| 4 | 0% | H3 CUBIC | 18.09 | 16.99 | 1212 / 1905 | 216 / 220 | 22 / 0 | 74 / 0 |
| 4 | 0% | H3 BBR | 18.04 | 16.83 | 775 / 1899 | 216 / 228 | 27 / 0 | 74 / 0 |
| 1 | 1% | H2 | 1.21 | 1.21 | 2606 / – | 2489 / – | 11 / 0 | 12 / 0 |
| 1 | 1% | H3 CUBIC | 1.78 | 1.52 | 212 / 402 | 207 / 524 | 65 / 0 | 68 / 0 |
| 1 | 1% | H3 BBR | 2.15 | 2.57 | 203 / 223 | 202 / 341 | 71 / 0 | 71 / 0 |

With no configured loss, pacing below the link rate combined with per-flow
scheduling shortened the request tail while sacrificing some bulk goodput.
The benefit depends on where queues form. In the 1% loss case the outer H2
TCP connection can stall all inner flows, and the shorter queues cannot
prevent that. The measurements do not justify a global switch to BBR or
enabling pacing by default.

### What was tuned

We first tried smaller transport queues and a fixed rate separately.
Shortening local buffers alone sometimes increased request latency.
A first per-flow scheduler dropped several packets in the same burst and
could reduce TCP goodput. A follow-up limited drops to one per 100 ms per
flow but still signalled congestion too early. The final experiment above
uses a minimum depth of 128 packets and a minimum age of 60 ms before
signalling. These are experimental thresholds for this workload.

## Congestion controller sweep

One exploratory trial per cell with five measured seconds, a two-second
warmup and one bulk download on a 20 Mbit/s link. Each cell is goodput in
Mbit/s followed by successful request median in ms and successes / failures.
Very low counts are common at high loss. The carrier sweep used the default
queues on an earlier build of this change, before adding the flow scheduler
and queue timings. It used the same Quinn congestion controllers.
The burst case has a nominal 1% loss in each direction and the asymmetric
case has a 2 Mbit/s uplink. The regular rows use independent packet loss
per direction. Seeds match within a row but packet numbers and timings differ.

| RTT | Loss / path | H2 | H3 CUBIC | H3 BBR |
| ---: | --- | --- | --- | --- |
| 50 ms | 0% | 18.14 · 555 · 7 / 0 | 18.04 · 560 · 7 / 0 | 18.04 · 458 · 8 / 0 |
| 50 ms | 0.1% | 17.72 · 766 · 5 / 0 | 17.62 · 194 · 13 / 0 | 17.62 · 126 · 15 / 0 |
| 50 ms | 1% | 2.31 · 2262 · 2 / 0 | 4.72 · 121 · 16 / 0 | 2.83 · 102 · 13 / 0 |
| 50 ms | 3% | 1.26 · 3154 · 2 / 0 | 1.89 · 110 · 10 / 0 | 1.26 · 102 · 13 / 0 |
| 50 ms | 5% | 0.63 · 2165 · 2 / 0 | 1.15 · 103 · 11 / 0 | 1.68 · 108 · 11 / 0 |
| 100 ms | 0% | 18.25 · 1087 · 4 / 0 | 18.04 · 538 · 7 / 0 | 18.04 · 686 · 6 / 0 |
| 100 ms | 0.1% | 15.20 · 954 · 4 / 0 | 18.04 · 819 · 5 / 0 | 18.04 · 811 · 5 / 0 |
| 100 ms | 1% | 1.26 · – · 0 / 1 | 7.13 · 231 · 11 / 0 | 4.40 · 202 · 10 / 0 |
| 100 ms | 3% | 0.73 · 3603 · 2 / 0 | 0.84 · 204 · 13 / 0 | 1.36 · 271 · 7 / 0 |
| 100 ms | 5% | 0.52 · 1762 · 2 / 0 | 0.94 · – · 0 / 1 | 0.73 · 202 · 12 / 0 |
| 200 ms | 0% | 18.14 · 1708 · 3 / 0 | 18.04 · 626 · 7 / 0 | 10.91 · 405 · 9 / 0 |
| 200 ms | 0.1% | 8.91 · 803 · 7 / 0 | 17.30 · 700 · 6 / 0 | 8.81 · 404 · 9 / 0 |
| 200 ms | 1% | 1.26 · 4983 · 1 / 0 | 2.83 · 441 · 8 / 0 | 3.46 · 404 · 9 / 0 |
| 200 ms | 3% | 0.42 · 4107 · 2 / 0 | 1.36 · 671 · 6 / 0 | 1.57 · 404 · 9 / 0 |
| 200 ms | 5% | 0.31 · 4773 · 1 / 1 | 0.31 · 431 · 4 / 0 | 0.42 · 838 · 4 / 0 |
| 300 ms | 0% | 17.72 · 872 · 5 / 0 | 8.28 · 613 · 7 / 0 | 14.99 · 624 · 6 / 0 |
| 300 ms | 0.1% | 0.73 · 2512 · 2 / 0 | 5.14 · 608 · 7 / 0 | 5.03 · 604 · 7 / 0 |
| 300 ms | 1% | 1.15 · 3163 · 2 / 0 | 3.36 · 903 · 4 / 0 | 2.62 · 604 · 7 / 0 |
| 300 ms | 3% | 0.94 · 2669 · 2 / 0 | 0.31 · 1017 · 5 / 0 | 0.63 · 605 · 5 / 0 |
| 300 ms | 5% | 0.21 · 4718 · 2 / 0 | 0.31 · 1317 · 3 / 0 | 0.84 · 613 · 6 / 0 |
| 100 ms | burst | 3.46 · 1461 · 4 / 0 | 6.92 · 234 · 12 / 0 | 5.77 · 205 · 10 / 0 |
| 100 ms | asymmetric | 18.14 · 1059 · 4 / 0 | 18.04 · 694 · 6 / 0 | 17.72 · 539 · 7 / 0 |

## Reproduction and limits

See [the tuning guide](TRANSPORT-TUNING.md) for commands, seeds and counter
definitions. For the sweep use the default seed 127 and add `--stress`.
For the focused comparisons use seeds 4501, 7802 and 4503 respectively.
Use `--jobs 3` for the same concurrency, or one worker for cleaner
measurements. Probe timeouts, loss on the access link, the kernel's
congestion control, CPU scheduling, and the short startup window can all
change the result. These local tests do not establish performance on a
particular ISP, behavior on a physical mobile device or filtering resistance.
