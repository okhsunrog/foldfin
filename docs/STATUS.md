# Engine status — 2026-12-21

Local [throughput and recovery measurements](TUN-PERFORMANCE-2026-12-21.md)
cover the revised packet engine, multiple H2 connections and Linux TUN queues.
The [library guide](LIBRARY.md) describes credit allocation, H3 path checks and
packet-device limits. No remote rollout or host application update is included.

## Delivery snapshot — 2026-10-18

This is a delivery snapshot. IMPLEMENTATION and benchmark reports retain historical
results; they do not describe the deployed service or the current TLS fingerprint.

| Area | Implemented | Acceptance / delivery |
| --- | --- | --- |
| Foldfin engine | H2/H3 proxy and CONNECT-IP, admission, leases, multi-peer router, retained-device recovery | Local Rust and namespace coverage; earlier isolated Singapore actor recovery passed |
| Floppa server | API issuance/revocation, PostgreSQL grants, node synchronization, isolation, TLS reload and deployment artifacts | Merged via Floppa PR #57; local database and real-TUN acceptance recorded in SERVER-REVIEW |
| Normal client flow | Automatic API provisioning/refresh, actor-owned credentials and repair | Floppa PR #58 (`7623ef0`), locally checked; full deployed flow pending |
| Limited rollout | `plans.foldfin_enabled`, initially admin plan only; checked at issuance and node synchronization | Floppa PR #58 (`9e71357`); production migration not applied by this work |
| Source distribution | Public MIT OR Apache-2.0 repository and pinned Git dependencies | Published; Floppa must bump its pin to consume subsequent engine changes |
| Production node | Deployment templates and operator contract available | Multi-user Singapore rollout, certificate issuance and live provisioning acceptance pending |
| Platform behavior | Host-owned route/DNS setup, Linux SO_MARK and Android protect/bind | Full/split OS DNS acceptance, physical IPv6 WAN and Android roaming remain open |

## Review follow-up

The router now supports `Router::start_with_config` with a shared queued-payload
budget. Defaults are 64 MiB total and 1 MiB per peer per direction. Limits must fit
at least the VPN MTU. Admission does not preallocate these bytes. Queue statistics
expose current/peak payload and global-budget drops. This is not a bound on process
RSS: queue metadata, transport queues, socket buffers and an in-flight device write
are separate. A shared budget does not guarantee fair allocation among peers.

Inbound saturation applies backpressure; outbound saturation drops the arriving
packet. Dequeue, peer removal, replacement and shutdown release the budget and wake
blocked senders. Replaced peers cannot retain queued payload indefinitely. A small
receive buffer returns InvalidInput while preserving the queued packet for retry.

`Session::stop` completes cleanup and releases its packet device before returning
the first task failure. That failure may have occurred during forwarding; it does
not imply incomplete cleanup. Cancellation retains task handles and an already
observed error for a later stop. Recovery and underlay changes log a preceding
carrier failure at debug level and continue; they do not fail solely because the
old carrier failed. A repeated completed stop succeeds.

The December update indexes route starts. Packet writes remain under the
generation lock. The generation fence and source/destination policy must
survive any optimization. H3 vendor patches remain necessary for this pinned
source; their rationale is in vendor/README.md.

## Next acceptance gates

1. Broader throughput/contention and adversarial load tests before claiming capacity.
   The regression suite includes budget saturation/release, replacement wakeups,
   undersized reads and 128 bursts across 16 slow plus 16 fast peers.
2. Normal Floppa account-to-client flow on the laptop: admin entitlement, issuance,
   connection, refresh/revocation, recovery, full/split routes and OS DNS rollback.
3. Deploy and exercise the multi-user Singapore node through the physical interface
   in an isolated namespace, retaining route/source/capture evidence.
4. Build/install the matching Android application and exercise lifecycle and roaming.

The earlier static-peer WAN tests do not satisfy the production provisioning gate.

Validation of this follow-up: formatting, all-target check/Clippy and Rust tests
passed with the default features and with H3. Proxy smoke tests and routed local
namespace acceptance passed for H2 and H3, including dual-stack TCP/UDP/ICMP,
reverse traffic, loss/delay and cleanup. These checks do not establish multi-user
WAN capacity or complete the Floppa production/Android gates above.

H3 PMTU follow-up: CONNECT-IP checks the 1280-byte minimum before each outgoing
packet and monitors Quinn's reported datagram capacity every 250 ms, including
idle/receive-only sessions. A detected reduction below that minimum terminates
the request; no detached monitor task or platform MTU change is introduced.
`PathMtu` remains typed when the client joins the failed tunnel. The session emits
CarrierLost while retaining its packet device. The monitor observes Quinn's path
estimate; it does not independently discover physical MTU changes or replace QUIC
black-hole detection. Tests simulate a capacity reduction after a valid initial
check and verify preservation of error classification. Physical roaming/PMTU
acceptance remains pending.

Floppa's existing actor handles CarrierLost through retained-device recovery.
A fresh H3 attempt that fails the minimum-capacity check permits H2 fallback in
Auto mode; H3Only remains H3-only. Its configured TUN MTU stays 1280. This code-path
review does not claim a new physical Floppa acceptance run or update its Git pin.

PMTU validation: default and H3 all-target check/Clippy and tests passed; the H3
suite has 44 tests including doctests. H3 proxy smoke and routed dual-stack local
namespace acceptance passed. The additional H3-without-client/server library
Clippy check passes; its all-target variant reports unused `Config::incoming`
and `allowed_ip` in unchanged test-only code. PMTU reduction itself is simulated
in the monitor regression, not injected into a physical WAN path.
