//! JSON diagnostics for an explicitly selected endpoint and optional test echo.
//! Do not serialize error chains, request headers or test payloads.
use super::{Carrier, Client, ClientConfig};
use crate::error::{Error, Result};
use serde_json::{Value, json};
use std::{
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, lookup_host},
    time::timeout,
};

#[derive(clap::Args)]
pub(super) struct Args {
    #[arg(long)]
    server: String,
    #[arg(long)]
    server_name: String,
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Include QUIC/H3 in addition to TCP/H2.
    #[cfg(feature = "h3")]
    #[arg(long)]
    h3: bool,
    /// Test an operator-controlled TCP echo endpoint via authenticated CONNECT.
    #[arg(long)]
    echo_target: Option<String>,
    /// Also GET / over verified HTTPS/H2 at this port on the same IP.
    #[arg(long,value_parser=clap::value_parser!(u16).range(1..))]
    control_port: Option<u16>,
    /// Repeat with fresh connections.
    #[arg(long,default_value_t=1,value_parser=clap::value_parser!(u32).range(1..=20))]
    rounds: u32,
    /// Wait before the final probe on each established carrier.
    #[arg(long,default_value_t=0,value_parser=clap::value_parser!(u64).range(0..=3600))]
    hold_seconds: u64,
}

fn category(error: &Error) -> &'static str {
    match error {
        Error::Tls(_) => "tls",
        Error::InvalidConfig(_) => "configuration",
        Error::Io(e) => match e.kind() {
            std::io::ErrorKind::ConnectionReset => "reset",
            std::io::ErrorKind::ConnectionRefused => "refused",
            std::io::ErrorKind::UnexpectedEof => "eof",
            _ => "io",
        },
        Error::Timeout(_) => "timeout",
        Error::Rejected(_) => "rejected",
        Error::Closed => "closed",
        Error::ControlClosed => "control_closed",
        Error::DeviceClosed => "device_closed",
        Error::PeerCancelled => "peer_cancelled",
        Error::Unsupported(_) => "unsupported",
        Error::PathMtu { .. } => "mtu",
        Error::H2(_) => "h2",
        Error::Protocol(_) => "protocol",
    }
}

async fn step<T>(
    log: &mut Vec<Value>,
    name: &'static str,
    op: impl Future<Output = Result<T>>,
) -> Result<T> {
    let start = Instant::now();
    let result = timeout(crate::DEADLINE, op)
        .await
        .unwrap_or(Err(Error::Timeout(name)));
    let mut data =
        json!({"stage":name,"elapsed_us":start.elapsed().as_micros(),"ok":result.is_ok()});
    if let Err(e) = &result {
        data["error"] = json!(category(e));
        if let Error::Rejected(code) = e {
            data["status"] = json!(code);
        }
    }
    log.push(data);
    result
}

async fn echo(log: &mut Vec<Value>, carrier: &Carrier, target: &str, size: usize) -> Result<()> {
    let stream = step(log, "connect", carrier.open_tcp(target)).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sent: Vec<u8> = (0..size).map(|i| i.wrapping_mul(31) as u8).collect();
    let mut received = vec![0; size];
    let (mut tx, mut rx) = (0, 0);
    let result = step(log, "echo", async {
        let send = async {
            while tx < size {
                let n = writer.write(&sent[tx..]).await?;
                if n == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                tx += n;
            }
            writer.shutdown().await
        };
        let recv = async {
            while rx < size {
                let n = reader.read(&mut received[rx..]).await?;
                if n == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                rx += n;
            }
            Ok::<_, std::io::Error>(())
        };
        tokio::try_join!(send, recv)?;
        if sent != received {
            return Err(Error::Protocol(anyhow::anyhow!("echo mismatch")));
        }
        Ok(())
    })
    .await;
    let record = log.last_mut().unwrap();
    record["expected_bytes"] = json!(size);
    record["written_bytes"] = json!(tx);
    record["read_bytes"] = json!(rx);
    result
}

impl Args {
    async fn attempt(
        &self,
        log: &mut Vec<Value>,
        config: ClientConfig,
        addr: SocketAddr,
        mode: &str,
    ) -> Result<()> {
        let carrier: Carrier = if mode == "h3" {
            #[cfg(feature = "h3")]
            {
                step(
                    log,
                    "quic_tls_h3",
                    super::automatic::dial(
                        crate::auto::Protocol::H3,
                        addr,
                        config,
                        Default::default(),
                    ),
                )
                .await?
            }
            #[cfg(not(feature = "h3"))]
            unreachable!()
        } else {
            let tcp = step(log, "tcp", async { Ok(TcpStream::connect(addr).await?) }).await?;
            let client = step(log, "tls_h2", Client::connect_over(config, tcp)).await?;
            if mode == "https" {
                let response = step(log, "get", client.control_get(addr.port())).await;
                client.stop().await?;
                let (code, bytes) = response?;
                let record = log.last_mut().unwrap();
                record["status"] = json!(code);
                record["read_bytes"] = json!(bytes);
                return Ok(());
            }
            client.into()
        };
        let result = async {
            step(log, "probe", carrier.probe()).await?;
            if let Some(target) = &self.echo_target {
                for size in [1024, 65536, 1048576] {
                    echo(log, &carrier, target, size).await?;
                }
            }
            if self.hold_seconds != 0 {
                tokio::time::sleep(Duration::from_secs(self.hold_seconds)).await;
                step(log, "probe_after_idle", carrier.probe()).await?;
            }
            Ok(())
        }
        .await;
        carrier.stop().await?;
        result
    }

    pub(super) async fn run(self) -> anyhow::Result<()> {
        let config = ClientConfig {
            authority: self.server.clone(),
            server_name: self.server_name.clone(),
            credential: super::credential()?,
            additional_ca_pem: self.ca.as_ref().map(std::fs::read).transpose()?,
        };
        let mut report = Vec::new();
        let mut passed = true;
        let modes = [
            ("h2", true),
            #[cfg(feature = "h3")]
            ("h3", self.h3),
            ("https", self.control_port.is_some()),
        ];
        for round in 1..=self.rounds {
            let mut log = Vec::new();
            let resolution = step(&mut log, "resolve", async {
                let addrs: Vec<_> = lookup_host(&self.server).await?.take(16).collect();
                if addrs.is_empty() {
                    return Err(Error::Closed);
                }
                Ok(addrs)
            })
            .await;
            report.push(json!({"round":round,"mode":"dns","steps":log}));
            let Ok(addresses) = resolution else {
                passed = false;
                continue;
            };
            for addr in addresses {
                for (mode, enabled) in modes {
                    if !enabled {
                        continue;
                    }
                    let mut remote = addr;
                    if mode == "https" {
                        remote.set_port(self.control_port.unwrap());
                    }
                    let mut log = Vec::new();
                    let result = self.attempt(&mut log, config.clone(), remote, mode).await;
                    passed &= result.is_ok();
                    report.push(json!({"round":round,"remote":remote,"mode":mode,
                        "ok":result.is_ok(),"steps":log}));
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({"version":1,"ok":passed,"attempts":report}))?
        );
        anyhow::ensure!(passed, "one or more diagnostic steps failed");
        Ok(())
    }
}
