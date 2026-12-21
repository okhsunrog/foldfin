//! Process adapters for the CLI and legacy client/server launchers.
#[cfg(feature = "h3")]
mod automatic;
mod diagnose;
use crate::{
    client::{Client, ClientConfig},
    credential::Credential,
    server::{Server, ServerConfig},
    session::Carrier,
};
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::rustls;

#[derive(Parser)]
#[command(
    name = "foldfin",
    version,
    about = "TLS/H2 TCP proxy and CONNECT-IP VPN"
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Client(ClientArgs),
    Server(ServerArgs),
    /// Emit a JSON report for the selected endpoint.
    Diagnose(diagnose::Args),
}

fn init_logging() {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

fn credential() -> Result<Credential> {
    let token = std::env::var("FOLDFIN_TOKEN")?;
    Ok(Credential::bearer(token)?)
}

async fn shutdown() {
    #[cfg(unix)]
    {
        // Service managers send SIGTERM. Close QUIC explicitly instead of
        // leaving the peer's static VPN slot occupied until the idle timeout.
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => (),
                    _ = terminate.recv() => (),
                }
            }
            Err(error) => {
                tracing::error!(%error, "cannot register termination handler");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

fn vpn_config(
    local: Vec<IpAddr>,
    peer: Vec<IpAddr>,
    local_routes: Vec<ipnet::IpNet>,
    peer_routes: Vec<ipnet::IpNet>,
) -> Result<crate::vpn::Config> {
    let config = crate::vpn::Config {
        local,
        peer,
        local_routes,
        peer_routes,
    };
    config.validate()?;
    Ok(config)
}

pub async fn run() -> Result<()> {
    init_logging();
    match Cli::parse().command {
        Command::Client(args) => run_client(args).await,
        Command::Server(args) => run_server(args).await,
        Command::Diagnose(args) => args.run().await,
    }
}

pub async fn client() -> Result<()> {
    init_logging();
    run_client(ClientArgs::parse()).await
}
pub async fn server() -> Result<()> {
    init_logging();
    run_server(ServerArgs::parse()).await
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Transport {
    H2,
    #[cfg(feature = "h3")]
    H3,
    /// Probe H2/H3 and recover a VPN on the same packet device.
    #[cfg(feature = "h3")]
    Auto,
}
#[derive(clap::Args)]
struct TransportArgs {
    /// Queue policy. Adaptive uses local transport feedback for VPN pacing.
    #[arg(long, value_enum, default_value = "throughput")]
    queue: crate::transport::QueuePolicy,
    /// HTTP/3 congestion controller. BBR is experimental.
    #[cfg(feature = "h3")]
    #[arg(long, value_enum)]
    quic_cc: Option<crate::transport::Congestion>,
    /// Outbound VPN Mbit/s per tunnel. Acts as a ceiling in adaptive mode.
    #[arg(long, requires = "tun")]
    vpn_rate_mbps: Option<std::num::NonZeroU32>,
    /// Log carrier counters as JSON every 500 ms (adaptive 250 ms).
    #[arg(long)]
    transport_stats: bool,
}
impl TransportArgs {
    fn policy(self) -> crate::transport::TransportConfig {
        let mut policy = crate::transport::TransportConfig {
            queue: self.queue,
            #[cfg(feature = "h3")]
            congestion: self.quic_cc.unwrap_or_default(),
            vpn_rate_mbps: self.vpn_rate_mbps,
            on_sample: None,
        };
        if self.transport_stats {
            policy.on_sample = Some(Arc::new(|stats| {
                if let Ok(json) = serde_json::to_string(&stats) {
                    tracing::info!("foldfin_transport {json}");
                }
            }));
        }
        policy
    }
}

#[derive(Parser)]
pub struct ClientArgs {
    #[command(flatten)]
    tuning: TransportArgs,
    #[arg(long, default_value = "127.0.0.1:1080")]
    listen: SocketAddr,
    #[arg(long, value_enum, default_value = "h2")]
    transport: Transport,
    /// Server address, e.g. vpn.example.com:443; TLS name is set separately.
    #[arg(long)]
    server: String,
    /// Additional dial targets sharing the original TLS identity and authority.
    #[cfg(feature = "h3")]
    #[arg(long)]
    fallback_server: Vec<String>,
    #[arg(long)]
    server_name: String,
    /// Additional trusted PEM CA certificate. Never disables verification.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Use VPN instead of SOCKS, attaching to an already prepared Linux TUN.
    #[arg(long)]
    tun: Option<String>,
    #[arg(long, value_delimiter = ',')]
    vpn_local: Vec<IpAddr>,
    #[arg(long, value_delimiter = ',')]
    vpn_peer: Vec<IpAddr>,
    /// Networks reachable locally and advertised to the peer.
    #[arg(long, value_delimiter = ',')]
    vpn_local_routes: Vec<ipnet::IpNet>,
    /// Administrative allowlist for networks advertised by the peer.
    #[arg(long, value_delimiter = ',')]
    vpn_peer_routes: Vec<ipnet::IpNet>,
}

#[derive(Parser)]
pub struct ServerArgs {
    #[command(flatten)]
    tuning: TransportArgs,
    /// Also serve HTTP/3 on UDP at the same listen address.
    #[cfg(feature = "h3")]
    #[arg(long)]
    h3: bool,
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
    /// Permit LAN/loopback targets. Only for trusted local experiments.
    #[arg(long)]
    allow_private: bool,
    /// Enable the single-peer Linux VPN prototype on an already prepared TUN.
    #[arg(long)]
    tun: Option<String>,
    #[arg(long, value_delimiter = ',')]
    vpn_local: Vec<std::net::IpAddr>,
    #[arg(long, value_delimiter = ',')]
    vpn_peer: Vec<std::net::IpAddr>,
    /// Networks reachable locally and advertised to the peer.
    #[arg(long, value_delimiter = ',')]
    vpn_local_routes: Vec<ipnet::IpNet>,
    /// Administrative allowlist for networks advertised by the peer.
    #[arg(long, value_delimiter = ',')]
    vpn_peer_routes: Vec<ipnet::IpNet>,
}

#[cfg(feature = "h3")]
fn tune_udp_socket(socket: &std::net::UdpSocket) {
    if let Err(error) = crate::h3_transport::tune_udp_socket(socket) {
        tracing::debug!(%error, "using OS UDP buffer limits");
    }
}

async fn run_client(args: ClientArgs) -> Result<()> {
    #[cfg(feature = "h3")]
    ensure!(
        args.tuning.quic_cc.is_none() || matches!(args.transport, Transport::H3 | Transport::Auto),
        "--quic-cc requires --transport h3 or auto"
    );
    let tuning = args.tuning.policy();
    ensure!(
        args.listen.ip().is_loopback(),
        "SOCKS listener must be loopback"
    );
    let policy = if args.tun.is_some() {
        Some(vpn_config(
            args.vpn_local,
            args.vpn_peer,
            args.vpn_local_routes,
            args.vpn_peer_routes,
        )?)
    } else {
        ensure!(
            args.vpn_local.is_empty()
                && args.vpn_peer.is_empty()
                && args.vpn_local_routes.is_empty()
                && args.vpn_peer_routes.is_empty(),
            "VPN addresses require --tun"
        );
        None
    };
    let config = ClientConfig {
        authority: args.server.clone(),
        server_name: args.server_name,
        credential: credential()?,
        additional_ca_pem: args.ca.map(std::fs::read).transpose()?,
    };
    #[cfg(feature = "h3")]
    let endpoints = {
        ensure!(
            args.fallback_server.is_empty() || matches!(args.transport, Transport::Auto),
            "--fallback-server requires --transport auto"
        );
        let mut endpoints = vec![args.server.clone()];
        endpoints.extend(args.fallback_server);
        endpoints
    };
    #[cfg(all(target_os = "linux", feature = "h3"))]
    if matches!(args.transport, Transport::Auto)
        && let (Some(name), Some(policy)) = (&args.tun, &policy)
    {
        return automatic::vpn(name, &endpoints, &config, &tuning, policy.clone()).await;
    }
    let client: Carrier = match args.transport {
        #[cfg(feature = "h3")]
        Transport::Auto => automatic::proxy(&endpoints, &config, &tuning).await?,
        Transport::H2 => {
            let tcp = timeout(crate::DEADLINE, TcpStream::connect(&args.server)).await??;
            Client::connect_over_with_config(config, tcp, tuning)
                .await?
                .into()
        }
        #[cfg(feature = "h3")]
        Transport::H3 => {
            let address = timeout(crate::DEADLINE, tokio::net::lookup_host(&args.server))
                .await??
                .next()
                .ok_or_else(|| anyhow::anyhow!("server has no resolved address"))?;
            let socket = std::net::UdpSocket::bind(if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })?;
            tune_udp_socket(&socket);
            crate::h3_client::Client::connect_over_with_config(config, socket, address, tuning)
                .await?
                .into()
        }
    };
    let result: Result<()> = if let Some(policy) = policy {
        #[cfg(target_os = "linux")]
        {
            let name = args.tun.unwrap();
            let mtu = crate::adapters::tun::check_mtu(&name, client.vpn_mtu())?;
            let prepared = client
                .prepare_vpn(policy)
                .await
                .context("IP tunnel rejected")?;
            let device = crate::adapters::tun::Tun::open(&name)?.into_device();
            let tunnel = prepared.start(device);
            let run = async {
                use crate::stats::SessionState;
                let mut state = tunnel.subscribe();
                let ready = state
                    .wait_for(|s| !matches!(s, SessionState::AwaitingConfiguration))
                    .await
                    .is_ok_and(|s| matches!(*s, SessionState::Running));
                if ready {
                    tracing::info!("CONNECT-IP ready on {} (static peer, MTU {})", name, mtu);
                    tunnel.closed().await;
                }
            };
            tokio::select! { _ = shutdown() => {}, _ = run => {} }
            tunnel.stop().await.map_err(Into::into)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = policy;
            anyhow::bail!("named TUN CLI requires Linux; embed packet IO on other platforms");
        }
    } else {
        crate::adapters::socks::serve(
            TcpListener::bind(args.listen).await?,
            client.clone(),
            shutdown(),
        )
        .await
    };
    client.stop().await?;
    result
}

async fn run_server(args: ServerArgs) -> Result<()> {
    #[cfg(feature = "h3")]
    ensure!(
        args.tuning.quic_cc.is_none() || args.h3,
        "--quic-cc requires --h3"
    );
    let vpn = if let Some(name) = args.tun {
        let policy = vpn_config(
            args.vpn_local,
            args.vpn_peer,
            args.vpn_local_routes,
            args.vpn_peer_routes,
        )?;
        #[cfg(target_os = "linux")]
        {
            #[cfg(feature = "h3")]
            let max = if args.h3 {
                crate::vpn::H3_MTU
            } else {
                crate::vpn::MTU
            };
            #[cfg(not(feature = "h3"))]
            let max = crate::vpn::MTU;
            crate::adapters::tun::check_mtu(&name, max)?;
            Some(crate::server::VpnConfig {
                policy,
                device: Arc::new(crate::adapters::tun::NamedTun(name)),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, policy);
            anyhow::bail!("named TUN CLI requires Linux");
        }
    } else {
        ensure!(
            args.vpn_local.is_empty()
                && args.vpn_peer.is_empty()
                && args.vpn_local_routes.is_empty()
                && args.vpn_peer_routes.is_empty(),
            "VPN addresses require --tun"
        );
        None
    };
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(
        args.cert,
    )?))
    .collect::<std::io::Result<Vec<_>>>()?;
    let key =
        rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(args.key)?))?
            .ok_or_else(|| anyhow::anyhow!("PEM private key missing"))?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let server = Server::new(ServerConfig {
        tls: Arc::new(tls),
        credential: credential()?,
        allow_private: args.allow_private,
        vpn,
    })?
    .with_transport_config(args.tuning.policy());
    #[cfg(feature = "h3")]
    if args.h3 {
        let tcp = TcpListener::bind(args.listen).await?;
        let udp = std::net::UdpSocket::bind(tcp.local_addr()?)?;
        tune_udp_socket(&udp);
        let (cancel, mut first) = tokio::sync::watch::channel(false);
        let mut second = first.clone();
        let h2 = server.serve(tcp, async {
            let _ = first.changed().await;
        });
        let h3 = server.serve_h3(udp, async {
            let _ = second.changed().await;
        });
        tokio::pin!(h2, h3);
        let (a, b) = tokio::select! {
            result = &mut h2 => (Some(result), None),
            result = &mut h3 => (None, Some(result)),
            _ = shutdown() => (None, None),
        };
        cancel.send_replace(true);
        let a = match a {
            Some(result) => result,
            None => h2.await,
        };
        let b = match b {
            Some(result) => result,
            None => h3.await,
        };
        a?;
        b?;
        return Ok(());
    }
    server
        .serve(TcpListener::bind(args.listen).await?, shutdown())
        .await?;
    Ok(())
}
