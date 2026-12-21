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

async fn addresses(servers: &[String]) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    let mut last = Error::Closed;
    for host in servers {
        match timeout(crate::DEADLINE, lookup_host(host)).await {
            Ok(Ok(addresses)) => {
                for addr in addresses.take(16) {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
            Ok(Err(error)) => last = Error::Io(error),
            Err(_) => last = Error::Timeout("endpoint resolution"),
        }
    }
    if out.is_empty() { Err(last) } else { Ok(out) }
}

pub(super) async fn proxy(
    servers: &[String],
    config: &ClientConfig,
    tuning: &TransportConfig,
) -> Result<Carrier> {
    let mut last = Error::Closed;
    for addr in addresses(servers).await? {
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
    let run = async {
        let mut policies = std::collections::HashMap::<SocketAddr, Auto>::new();
        let mut previous = None;
        let mut failures = 0u32;
        'retry: loop {
            let mut connected = false;
            let mut last = Error::Closed;
            let mut candidates = match addresses(servers).await {
                Ok(list) => list,
                Err(error) => {
                    last = error;
                    Vec::new()
                }
            };
            candidates.sort_by_key(|addr| Some(*addr) != previous);
            policies.retain(|addr, _| candidates.contains(addr));
            for addr in candidates {
                let selector = policies.entry(addr).or_default();
                let kind = match selector
                    .attach(&mut session, |kind| {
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
                    Err(Error::Rejected(409)) if previous == Some(addr) => {
                        last = Error::Rejected(409);
                        break;
                    }
                    Err(error) => return Err(error),
                };
                previous = Some(addr);
                connected = true;
                tracing::info!(transport = ?kind, reconnects = session.reconnects(), "CONNECT-IP ready on {name} (MTU {mtu})");
                let since = tokio::time::Instant::now();
                tokio::select! {
                    result = selector.watch(&mut session, kind) => result?,
                    Some(()) = changed.recv() => {
                        session.underlay_changed().await;
                        policies.clear();
                        failures = 0;
                        tracing::info!("re-evaluating network after SIGHUP");
                        continue 'retry;
                    }
                }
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
    };
    let result: Result<()> = tokio::select! { _ = shutdown() => Ok(()), result = run => result };
    let stopped = session.stop().await;
    result?;
    stopped?;
    Ok(())
}
