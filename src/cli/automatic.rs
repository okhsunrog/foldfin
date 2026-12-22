use super::{Carrier, Client, ClientConfig, tune_udp_socket};
use crate::{
    auto::{Auto, Protocol},
    error::{Error, Result},
    transport::TransportConfig,
};
use std::net::SocketAddr;
use tokio::{
    net::{TcpStream, lookup_host},
    time::timeout,
};
#[cfg(target_os = "linux")]
use {super::shutdown, crate::session::Session, std::time::Duration};

pub(super) async fn dial(
    kind: Protocol,
    addr: SocketAddr,
    config: ClientConfig,
    tuning: TransportConfig,
) -> Result<Carrier> {
    match kind {
        Protocol::H2 => {
            Ok(
                Client::connect_over_with_config(config, TcpStream::connect(addr).await?, tuning)
                    .await?
                    .into(),
            )
        }
        Protocol::H3 => {
            let udp = std::net::UdpSocket::bind(if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })?;
            tune_udp_socket(&udp);
            Ok(
                crate::h3_client::Client::connect_over_with_config(config, udp, addr, tuning)
                    .await?
                    .into(),
            )
        }
    }
}

// Keep the logical endpoint separate from its current A/AAAA answers. A
// cached address is only used on failure of that endpoint's own lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Target {
    server: usize,
    addr: SocketAddr,
}

fn add_answers(
    out: &mut Vec<Target>,
    server: usize,
    answers: impl Iterator<Item = SocketAddr>,
    previous: Option<Target>,
) {
    let mut answered = false;
    for addr in answers.take(16) {
        answered = true;
        if !out.iter().any(|v| v.addr == addr) {
            out.push(Target { server, addr });
        }
    }
    if !answered
        && let Some(old) = previous
        && old.server == server
        && !out.iter().any(|v| v.addr == old.addr)
    {
        out.push(old);
    }
}

async fn addresses(servers: &[String], previous: Option<Target>) -> Result<Vec<Target>> {
    let mut out = Vec::new();
    let mut last = Error::Closed;
    for (server, host) in servers.iter().enumerate() {
        let result = timeout(crate::DEADLINE, lookup_host(host)).await;
        match result {
            Ok(Ok(list)) => {
                add_answers(&mut out, server, list, previous);
                continue;
            }
            Ok(Err(error)) => last = Error::Io(error),
            Err(_) => last = Error::Timeout("endpoint resolution"),
        }
        add_answers(&mut out, server, std::iter::empty(), previous);
    }
    if out.is_empty() { Err(last) } else { Ok(out) }
}

pub(super) async fn proxy(
    servers: &[String],
    config: &ClientConfig,
    tuning: &TransportConfig,
) -> Result<Carrier> {
    let mut last = Error::Closed;
    for Target { addr, .. } in addresses(servers, None).await? {
        match Auto::default()
            .connect(|kind| dial(kind, addr, config.clone(), tuning.clone()))
            .await
        {
            Ok(c) => return Ok(c),
            Err(e) if e.permits_transport_fallback() => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

#[cfg(target_os = "linux")]
pub(super) async fn vpn(
    name: &str,
    servers: &[String],
    config: &ClientConfig,
    tuning: &TransportConfig,
    ip: crate::vpn::Config,
) -> anyhow::Result<()> {
    let mtu = crate::adapters::tun::check_mtu(name, crate::vpn::H3_MTU)?;
    let mut session = Session::new(ip, crate::adapters::tun::Tun::open(name)?.into_device())?;
    let mut changed = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut previous = None;
    let run = async {
        loop {
            // Drop an in-flight operation first. Session retains its cleanup
            // handles until underlay_changed joins them. Each new path gets
            // fresh cooldowns and a fresh retry budget.
            tokio::select! {
                biased;
                Some(()) = changed.recv() => {
                    session.underlay_changed().await;
                    tracing::info!("re-evaluating network after SIGHUP");
                }
                result = run_path(&mut session, servers, config, tuning, &mut previous, name, mtu) => return result,
            }
        }
    };
    let result: Result<()> = tokio::select! { _ = shutdown() => Ok(()), result = run => result };
    let stopped = session.stop().await;
    result?;
    stopped?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn draining(previous: Option<Target>, candidate: Target, error: &Error) -> bool {
    matches!(error, Error::Rejected(409)) && previous.is_some_and(|p| p.server == candidate.server)
}

#[cfg(target_os = "linux")]
async fn run_path(
    session: &mut Session,
    servers: &[String],
    config: &ClientConfig,
    tuning: &TransportConfig,
    previous: &mut Option<Target>,
    name: &str,
    mtu: usize,
) -> Result<()> {
    let mut policies = std::collections::HashMap::<SocketAddr, Auto>::new();

    let mut failures = 0u32;
    loop {
        let mut connected = false;
        let mut last = Error::Closed;
        let mut candidates = match addresses(servers, *previous).await {
            Ok(list) => list,
            Err(error) => {
                last = error;
                Vec::new()
            }
        };
        candidates.sort_by_key(|candidate| Some(*candidate) != *previous);
        policies.retain(|addr, _| candidates.iter().any(|c| c.addr == *addr));
        for target in candidates {
            let addr = target.addr;
            let selector = policies.entry(addr).or_default();
            let kind = match selector
                .attach(session, |kind| {
                    dial(kind, addr, config.clone(), tuning.clone())
                })
                .await
            {
                Ok(kind) => kind,
                Err(error) if error.permits_transport_fallback() => {
                    last = error;
                    continue;
                }
                // A static server can still be draining this client's
                // lost UDP session. Never evict or bypass that slot.
                Err(e) if draining(*previous, target, &e) => {
                    tracing::debug!("waiting for previous VPN slot to drain");
                    last = Error::Rejected(409);
                    break;
                }
                Err(error) => return Err(error),
            };
            *previous = Some(target);
            connected = true;
            tracing::info!(transport = ?kind, reconnects = session.reconnects(), "CONNECT-IP ready on {name} (MTU {mtu})");
            let since = tokio::time::Instant::now();
            selector.watch(session, kind).await?;
            tracing::warn!(transport = ?kind, "VPN carrier lost, retaining TUN");
            if since.elapsed() >= Duration::from_secs(30) {
                failures = 0;
            }
            break;
        }
        if !connected && previous.is_none() {
            return Err(last);
        }
        if failures >= 12 {
            return Err(last);
        }
        if failures > 0 {
            tokio::time::sleep(Duration::from_secs(1u64 << failures.min(3))).await;
        }
        failures += 1;
    }
}

#[cfg(all(target_os = "linux", test))]
mod tests {
    use super::*;
    #[test]
    fn dns_failure_keeps_only_the_matching_last_working_target() {
        let last = Target {
            server: 1,
            addr: "[2001:db8::1]:443".parse().unwrap(),
        };
        let alt = "192.0.2.3:443".parse().unwrap();
        let mut list = Vec::new();
        add_answers(&mut list, 0, std::iter::empty(), Some(last));
        assert!(list.is_empty());
        add_answers(&mut list, 1, std::iter::empty(), Some(last));
        assert_eq!(list, [last]);
        list.clear();
        add_answers(&mut list, 1, [alt, alt].into_iter(), Some(last));
        assert_eq!(
            list,
            [Target {
                server: 1,
                addr: alt
            }]
        );
    }
    #[test]
    fn slot_can_drain_across_address_families_but_not_across_identities() {
        let old = Target {
            server: 0,
            addr: "[2001:db8::1]:443".parse().unwrap(),
        };
        let next = Target {
            server: 0,
            addr: "192.0.2.2:443".parse().unwrap(),
        };
        assert!(draining(Some(old), next, &Error::Rejected(409)));
        assert!(!draining(None, next, &Error::Rejected(409)));
        assert!(!draining(
            Some(old),
            Target { server: 1, ..next },
            &Error::Rejected(409)
        ));
        for status in [401, 403] {
            assert!(!draining(Some(old), next, &Error::Rejected(status)));
        }
    }
}
