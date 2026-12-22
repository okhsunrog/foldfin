//! Optional per-request full-size datagram check. The client allocates even
//! context 2 (RFC 9484 §5). Only the proxy echoes, after admission.
//! Context zero remains exclusively for IP. No probe crosses a packet device.
#[cfg(feature = "client")]
use crate::{
    error::{Error, Result},
    h3_transport::Datagrams,
    vpn::H3_MTU,
};
#[cfg(feature = "client")]
use bytes::Bytes;
#[cfg(feature = "client")]
use std::time::Duration;
#[cfg(feature = "client")]
use tokio::sync::{Mutex, Notify, watch};

#[cfg(feature = "client")]
pub(crate) const RETRIES_MS: [u64; 4] = [400, 600, 900, 1500];
pub(crate) const HEADER: &str = "foldfin-datagram-probe";
pub(crate) const CONTEXT: u8 = 2;
pub(crate) const VALUE: &str = "2";

pub(crate) fn enabled(headers: &http::HeaderMap) -> bool {
    let mut all = headers.get_all(HEADER).iter();
    all.next().is_some_and(|h| h == VALUE) && all.next().is_none()
}

#[cfg(feature = "client")]
pub(crate) struct Probe {
    datagrams: Datagrams,
    stream: u64,
    sequence: Mutex<u64>,
    reply: watch::Sender<u64>,
    failed: Notify,
}

#[cfg(feature = "client")]
impl Probe {
    pub(crate) fn new(datagrams: Datagrams, stream: u64) -> Self {
        Self {
            datagrams,
            stream,
            sequence: Mutex::new(0),
            reply: watch::channel(0).0,
            failed: Notify::new(),
        }
    }
    pub(crate) fn acknowledge(&self, data: &[u8]) {
        if data.len() == H3_MTU {
            self.reply
                .send_replace(u64::from_be_bytes(data[..8].try_into().unwrap()));
        }
    }
    /// Serialize concurrent host and periodic checks. A reply can only satisfy
    /// the check that sent its sequence, including after future cancellation.
    pub(crate) async fn check(&self) -> Result<()> {
        let mut sequence = self.sequence.lock().await;
        *sequence = sequence.wrapping_add(1);
        let mut payload = vec![0; H3_MTU];
        payload[..8].copy_from_slice(&sequence.to_be_bytes());
        let payload = Bytes::from(payload);
        let mut reply = self.reply.subscribe();
        for millis in RETRIES_MS {
            self.datagrams
                .send_context(self.stream, CONTEXT, payload.clone())?;
            if let Ok(result) = tokio::time::timeout(
                Duration::from_millis(millis),
                reply.wait_for(|value| *value == *sequence),
            )
            .await
            {
                return result.map(|_| ()).map_err(|_| Error::Closed);
            }
        }
        self.failed.notify_one();
        Err(Error::Timeout("H3 VPN datagram probe"))
    }

    pub(crate) async fn monitor(&self) -> Result<()> {
        loop {
            tokio::select! {
                _ = self.failed.notified() => return Err(Error::Timeout("H3 VPN datagram probe")),
                _ = tokio::time::sleep(Duration::from_secs(30)) => self.check().await?,
            }
        }
    }
}
