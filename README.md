# Foldfin

Experimental Rust TCP proxy and IP VPN engine, embedded by Floppa VPN.
One library provides client and server roles; the standalone CLI uses the same
engine. Foldfin does not promise browser equivalence or proven censorship resistance.

## Current implementation

- TLS with rustls; HTTP/2 CONNECT and CONNECT-IP.
- Optional HTTP/3 with Quinn: TCP streams and CONNECT-IP datagrams.
- SOCKS5 TCP adapter and Linux/Android packet-device adapters.
- IPv4/IPv6 packets, explicit routed prefixes and validated control capsules.
- Caller-owned credentials, authorization leases, revocation and session admission.
- One shared packet router for multiple peers, with bounded per-peer queues.
- Client packet-device ownership retained across host-driven carrier recovery.

Chromium/BoringSSL support has been removed. Historical benchmark and fingerprint
reports describe older versions; their commands and conclusions are not current
feature documentation. CONNECT-UDP proxying is not implemented. UDP inside the IP
VPN is supported.

Floppa implements the API/database/node path, protected/marked outer sockets and
actor recovery. Automatic client provisioning and initial admin-plan access are
implemented in Floppa PR #58; production rollout and end-to-end acceptance remain
pending. See [current status](docs/STATUS.md) for implementation versus deployment
and [server review](docs/SERVER-REVIEW.md) for the historical findings.

## Ownership

The library owns protocol connections, stream/session admission, packet framing
and task cleanup. Its host owns the Tokio runtime, logging, credentials and
certificate lifecycle, TUN setup, routes, firewall, DNS and recovery policy.
Account/subscription management belongs to Floppa, not the protocol library.

The standalone server currently accepts one bearer credential and an optional
static VPN peer. A multi-user host uses `Authorizer`, `router::Router` and one
shared `Server` for both listeners. A default route alone is not client isolation
or an internet-exit deployment.

## Build and local verification

```sh
cargo build
cargo test
cargo test --features h3
cargo clippy --all-targets --features h3 -- -D warnings
uv run --no-project tests/smoke.py
uv run --no-project tests/smoke.py --h3
uv run --no-project tests/vpn_netns.py --routed
uv run --no-project tests/vpn_netns.py --routed --h3
```

Namespace tests require the tools and privileges described in
[local VPN testing](docs/LOCAL-VPN-TESTING.md). They use disposable interfaces and
routes. DNS queries in these tests do not prove integration with the OS resolver.
Set `TMPDIR` to a disk-backed diagnostic directory for temporary test material.

`foldfin client --help` and `foldfin server --help` describe CLI options.
Credentials use `FOLDFIN_TOKEN`; do not put real tokens in command arguments or
logs. Certificate verification remains enabled. The CLI opens an externally
prepared TUN and does not configure host routes or DNS.

For H3, prepare a TUN with MTU 1280 at both ends. A shared H2/H3 listener
uses the same limit. H2 alone supports up to 1500. Recent peers negotiate
[full-size H3 datagram probes](docs/LIBRARY.md#h3-datagram-checks).
A successful probe says nothing about OS DNS or internet forwarding.

The optional H3 dependencies currently require the isolated fixes documented in
[vendor/README.md](vendor/README.md). Embedding workspace roots must apply all
three Cargo patches; dependency-level patch tables are ignored by Cargo.

## Automatic VPN and diagnostics

With the h3 feature, `client --transport auto` selects H2 or H3 and can
recover a VPN on the same prepared 1280-byte TUN. Use `--queue adaptive` on
each VPN sender to experiment with feedback-based pacing. `foldfin diagnose`
outputs JSON. See [setup and limitations](docs/ADAPTIVE-TRANSPORT.md) and
[dynamic link measurements](docs/DYNAMIC-PATH.md).

## Transport tuning

H3 uses CUBIC by default. Use `--quic-cc bbr` to test Quinn's experimental
BBR on an H3 sender. For short requests competing with a bulk download on
a known 20 Mbit/s link, try `--queue fair --vpn-rate-mbps 18` on the server.
This trades some throughput for shorter queues. Use `--transport-stats` on
either endpoint to log RTT, congestion window and queue counters.
See [configuration and reproduction](docs/TRANSPORT-TUNING.md) and
[local mixed traffic results](docs/MIXED-TRANSPORT-2026-12-21.md).

## Documentation and acceptance

- [Library API and lifecycle](docs/LIBRARY.md)
- [Architecture](docs/ARCHITECTURE.md) and [product goals](docs/GOALS.md)
- [Current implementation and release gates](docs/STATUS.md)
- [Implementation history and open gates](docs/IMPLEMENTATION.md)
- [Server review and completion architecture](docs/SERVER-REVIEW.md)
- [Validation history](docs/VALIDATION.md)
- [Local H2/H3 performance and recovery checks](docs/TUN-PERFORMANCE-2026-12-21.md)
- [Measured Singapore H2 performance](docs/BENCHMARK-SINGAPORE-2026-10-12.md)

Only Singapore is in the current remote test cycle. Direct-WAN acceptance uses a
physical interface in an isolated namespace, with outer route, source and packet
capture evidence. There is no automatic fallback through an existing VPN.
H2/H3 actor recovery passed that path, but full internet tunnel, OS DNS lifecycle,
physical IPv6 WAN, physical Android and API/database/node acceptance remain open.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
Vendored dependencies retain their own licenses; see [vendor/README.md](vendor/README.md).
