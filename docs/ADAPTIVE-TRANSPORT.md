# Adaptive VPN, carrier recovery and diagnostics

These features are opt-in. The CLI still defaults to H2 with throughput queues.
Build with `cargo build --release --locked --features h3 --bin foldfin` to
enable automatic transport selection and QUIC diagnostics. The commands below
use an existing trusted setup and `FOLDFIN_TOKEN` supplied through the environment.
They do not configure routes, DNS, firewall rules or the TUN.

## Adaptive pacing

Add `--queue adaptive` to the VPN server for downloads and to the client for
uploads. Each carrier uses local observations. An optional `--vpn-rate-mbps N`
sets an upper bound on its pacing target. It is neither a guaranteed bandwidth
nor a strict wire-rate limit. Use `--transport-stats` to inspect
`queue.pacing_kbps`. The adaptive loop works without logging.

The sender uses the short transport buffers and per-flow scheduling. Every
250 ms it estimates recent delivery from TCP acknowledged bytes on supported
Linux builds or from the UDP transmit count on QUIC. UDP transmit bytes can
include packets that were subsequently lost. The controller also observes RTT
above the path minimum, changes in loss counters and queued bytes. It probes
upward when busy, grows more slowly near recent congestion and backs off when
the path queues. While the queue drains it uses recent delivery as a lower
bound on successive cuts. Sustained changes in propagation delay can reset the
baseline. After roughly five seconds of low traffic it restarts at 16 Mbit/s
or the configured ceiling, whichever is smaller. Targets range from 500 kbit/s
to 10 Gbit/s before applying the user ceiling.

The scheduler may drop a new arrival for a persistently backlogged flow at
depth 256 and age 60 ms, at most once per 500 ms per flow. The 512-packet
aggregate limit remains. Application traffic and other streams on the same
carrier can affect rate estimates. An idle or application-limited path cannot
reveal its full capacity. Without TCP_INFO, H2 retains fair scheduling with
the configured ceiling or no additional pacing. The underlying TCP or QUIC
congestion controller remains active. See [local experiments](DYNAMIC-PATH.md)
for observed tradeoffs.

## Automatic selection

An example with a prepared 1280-byte TUN and system-trusted certificate follows.

```sh
foldfin client --server vpn.example.org:443 --server-name vpn.example.org \
  --transport auto --tun ffvpn0 --vpn-local 198.18.0.1 --vpn-peer 198.18.0.2 \
  --queue adaptive --transport-stats
```

The client uses TLS verification and HTTP authority from the original
configuration throughout. Repeat `--fallback-server HOST:PORT` to supply
additional dial targets sharing that identity and VPN plan. Only supply
endpoints authorized to receive the same credential. The CLI looks up at most
16 addresses per name, removes duplicates and tries the last used address
first during recovery. No alternate underlying network or VPN is selected.

On a cold path the client concurrently establishes H2 and H3 connections and
measures a PING and an HTTP HEAD, respectively. These probes send no bearer
credential. Each dial and probe has its own 2.5 second timeout. H3 is preferred
unless its probe takes more than 4/3 of the H2 time plus 15 ms. These are
single round trips, not speed tests. A certificate or unclassified protocol
failure is terminal even if the other candidate responds. Only one candidate
at a time performs authenticated CONNECT-IP. The client waits for endpoint
configuration before announcing readiness. Failed authentication never triggers
a retry on a different transport.

During VPN operation the client checks health every eight seconds. Negotiated
H3 full-size datagram checks can independently terminate the carrier. Loss
triggers joined teardown and a new connection using the original TUN.
The failed protocol has lower priority for 60 seconds at that address.
A healthy session stays on its carrier when the cooldown expires. On Linux,
SIGHUP interrupts resolution, dial, attach, watch and backoff. The client
joins any old carrier before starting a new selection with a fresh budget.
If an endpoint lookup fails during recovery, the client may dial the last
successful address for that endpoint with the original TLS name. A successful
lookup replaces the candidate list. The CLI does not subscribe to OS network events.
After a previously successful connection, the CLI bounds consecutive recovery
cycles and backs off up to eight seconds. During recovery a 409 from another address of the same logical
endpoint can be retried within that budget while the old slot drains.
Initial 409 and authorization failures remain terminal. It never forces an
eviction. A fully blackholed old carrier may therefore delay recovery.
A new tunnel does not guarantee survival of inner TCP flows.

For SOCKS, `--transport auto` selects an initial carrier. A lost proxy
connection still closes its existing flows. Hosts can use
`auto::Auto::connect` for the same initial selection or `Auto::attach` and
`Auto::watch` with `session::Session` for VPN. Supply a dial closure that
prepares and protects the requested sockets. Keep one selector per endpoint
and network. After a network change call `Session::underlay_changed` and
`Auto::reset`. After cancelling an attachment, drain it with
`underlay_changed` or `stop` before reuse. The host controls retries and shutdown.

## Diagnosis

```sh
foldfin diagnose --server vpn.example.org:443 --server-name vpn.example.org \
  --h3 --rounds 2 --hold-seconds 10 --control-port 443 \
  --echo-target echo.example.org:31991 > report.json
```

The CLI reads the normal credential and optionally an additional `--ca` file.
It reports resolution, TCP connect, TLS/H2 or QUIC/TLS/H3 setup, carrier
round trips and optional checks in a versioned JSON document on stdout. Each
round resolves the name again and opens fresh connections. The optional
control performs an unauthenticated HTTPS GET of / on the same IP using H2
and the verified name. Any HTTP status establishes response reachability.
Reading stops at the first DATA frame reaching 1 MiB. No redirects are followed.

Only set `--echo-target` for a controlled TCP echo service allowed by the
proxy policy. This enables authenticated CONNECT and verifies 1 KiB, 64 KiB and
1 MiB exchanges using separate streams on the same connection. Written bytes
measure local acceptance. Read bytes measure data returned by the echo service.
They cannot locate a one-way drop on their own. Without this option a successful
probe does not verify authorization. The idle check repeats the carrier probe
after the requested interval. Network failures produce a partial report and a
nonzero exit status. Configuration failures can exit before producing JSON.
Reports contain endpoint IPs, timings, status and byte counts. They exclude
credentials and payload. This diagnostic does not open TUN, replace a VPN
session or attribute failures to filtering equipment.


## Local stress checks

Run each command with the same build on a Linux host with network namespace support.
Only the test namespaces have their links shaped or packets dropped.

```sh
uv run --no-project tests/vpn_netns.py --stress --h3
uv run --no-project tests/vpn_netns.py --stress
uv run --no-project tests/vpn_netns.py --stress --auto
```

These cover saturated H3 in each direction at 1 Mbit/s, a silent H2 client,
path changes during a QUIC dial, and reconnecting after the previous static
slot drains. The 64 KiB QUIC send limit bounds time spent behind queued
application data. It cannot guarantee success on an arbitrarily slow link.
