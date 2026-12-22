//! Opt-in H2/H3 policy. The host owns DNS, socket preparation, retries,
//! credentials and the packet device. Probing never opens a competing CONNECT-IP.
use crate::{
    error::{Error, Result},
    session::{Carrier, Event, Session},
};
use std::{future::Future, time::Duration};
use tokio::time::{Instant, timeout};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    H2,
    H3,
}

impl Protocol {
    fn other(self) -> Self {
        match self {
            Self::H2 => Self::H3,
            Self::H3 => Self::H2,
        }
    }
    fn matches(self, c: &Carrier) -> bool {
        matches!(
            (self, c),
            (Self::H2, Carrier::H2(_)) | (Self::H3, Carrier::H3(_))
        )
    }
}

/// Timing and outcome only. The observer must not block the connection task.
#[derive(Clone, Copy, Debug)]
pub enum Observation {
    Candidates {
        h2: Option<Duration>,
        h3: Option<Duration>,
        preferred: Option<Protocol>,
    },
    ConnectIp {
        protocol: Protocol,
        elapsed: Duration,
        success: bool,
    },
}
#[derive(Default)]
pub struct Auto {
    observer: Option<std::sync::Arc<dyn Fn(Observation) + Send + Sync>>,
    avoid: Option<(Protocol, Instant)>,
}

const COOLDOWN: Duration = Duration::from_secs(60);
const DIAL: Duration = Duration::from_millis(2500);

fn choose(h2: Duration, h3: Duration) -> Protocol {
    // Prefer datagrams for IP unless the TCP round trip is materially faster.
    if h3 > h2 + h2 / 3 + Duration::from_millis(15) {
        Protocol::H2
    } else {
        Protocol::H3
    }
}

async fn candidate<F: Future<Output = Result<Carrier>>>(
    kind: Protocol,
    dial: F,
) -> Result<(Carrier, Duration)> {
    let c = timeout(DIAL, dial)
        .await
        .map_err(|_| Error::Timeout("automatic carrier dial"))??;
    if !kind.matches(&c) {
        c.stop().await?;
        return Err(Error::InvalidConfig(
            "wrong carrier returned by dialer".into(),
        ));
    }
    let start = Instant::now();
    let result = timeout(DIAL, c.probe())
        .await
        .unwrap_or(Err(Error::Timeout("automatic carrier probe")));
    if let Err(e) = result {
        c.stop().await?;
        return Err(e);
    }
    Ok((c, start.elapsed()))
}

impl Auto {
    pub fn observe(&mut self, sink: impl Fn(Observation) + Send + Sync + 'static) {
        self.observer = Some(std::sync::Arc::new(sink));
    }
    async fn attach_observed(
        &self,
        session: &mut Session,
        carrier: Carrier,
        protocol: Protocol,
    ) -> Result<()> {
        let started = Instant::now();
        let result = attach_one(session, carrier).await;
        if let Some(f) = &self.observer {
            f(Observation::ConnectIp {
                protocol,
                elapsed: started.elapsed(),
                success: result.is_ok(),
            });
        }
        result
    }
    /// Reset per-path history when the host changes the underlying network.
    pub fn reset(&mut self) {
        self.avoid = None;
    }
    fn fail(&mut self, protocol: Protocol) {
        self.avoid = Some((protocol, Instant::now() + COOLDOWN));
    }
    fn preferred(&self) -> Option<Protocol> {
        self.avoid
            .filter(|(_, until)| Instant::now() < *until)
            .map(|(kind, _)| kind.other())
    }

    /// Probe both carriers without credentials on a cold path. Only a network
    /// or capability failure permits trying another authenticated request.
    /// A cancelled attempt can be drained by Session::underlay_changed or stop.
    pub async fn attach<D, F>(&mut self, session: &mut Session, mut dial: D) -> Result<Protocol>
    where
        D: FnMut(Protocol) -> F,
        F: Future<Output = Result<Carrier>>,
    {
        if matches!(
            session.snapshot(),
            Event::Running | Event::Recovering | Event::Closed
        ) {
            return Err(Error::InvalidConfig(
                "auto requires a detached session".into(),
            ));
        }
        let warm = self.preferred();
        let (first, carrier, standby) = self.candidates(&mut dial).await?;
        let result = self.attach_observed(session, carrier, first).await;
        if let Err(error) = &result
            && error.permits_transport_fallback()
        {
            self.fail(first);
            // A warm attempt may have skipped the standby handshake. The
            // preferred carrier can still fail MTU checks after a good probe.
            let other = match standby {
                Some(other) => Some(other),
                None if warm == Some(first) => {
                    Some(candidate(first.other(), dial(first.other())).await?.0)
                }
                None => None,
            };
            if let Some(other) = other {
                self.attach_observed(session, other, first.other()).await?;
                return Ok(first.other());
            }
        } else if let Some(other) = standby {
            other.stop().await?;
        }
        result?;
        Ok(first)
    }

    /// Select a carrier for SOCKS or direct TCP. No TCP flow is replayed.
    pub async fn connect<D, F>(&mut self, dial: D) -> Result<Carrier>
    where
        D: FnMut(Protocol) -> F,
        F: Future<Output = Result<Carrier>>,
    {
        let (_, selected, standby) = self.candidates(dial).await?;
        if let Some(other) = standby {
            other.stop().await?;
        }
        Ok(selected)
    }

    async fn candidates<D, F>(
        &mut self,
        mut dial: D,
    ) -> Result<(Protocol, Carrier, Option<Carrier>)>
    where
        D: FnMut(Protocol) -> F,
        F: Future<Output = Result<Carrier>>,
    {
        let choices = if let Some(preferred) = self.preferred() {
            if let Some(f) = &self.observer {
                f(Observation::Candidates {
                    h2: None,
                    h3: None,
                    preferred: Some(preferred),
                });
            }
            match candidate(preferred, dial(preferred)).await {
                Ok((c, _)) => (preferred, c, None),
                Err(e) if e.permits_transport_fallback() => {
                    self.fail(preferred);
                    let other = preferred.other();
                    let (c, _) = candidate(other, dial(other)).await?;
                    (other, c, None)
                }
                Err(e) => return Err(e),
            }
        } else {
            let (tcp, udp) = tokio::join!(
                candidate(Protocol::H2, dial(Protocol::H2)),
                candidate(Protocol::H3, dial(Protocol::H3))
            );
            if let Some(f) = &self.observer {
                f(Observation::Candidates {
                    h2: tcp.as_ref().ok().map(|x| x.1),
                    h3: udp.as_ref().ok().map(|x| x.1),
                    preferred: None,
                });
            }
            match (tcp, udp) {
                (Ok((tcp, t)), Ok((udp, u))) => {
                    tracing::debug!(
                        h2_ms = t.as_millis(),
                        h3_ms = u.as_millis(),
                        "carrier probes"
                    );
                    match choose(t, u) {
                        Protocol::H2 => (Protocol::H2, tcp, Some(udp)),
                        Protocol::H3 => (Protocol::H3, udp, Some(tcp)),
                    }
                }
                (Ok((tcp, _)), Err(e)) if e.permits_transport_fallback() => {
                    self.fail(Protocol::H3);
                    (Protocol::H2, tcp, None)
                }
                (Err(e), Ok((udp, _))) if e.permits_transport_fallback() => {
                    self.fail(Protocol::H2);
                    (Protocol::H3, udp, None)
                }
                (Ok((c, _)), Err(e)) | (Err(e), Ok((c, _))) => {
                    c.stop().await?;
                    return Err(e);
                }
                (Err(t), Err(u)) => return Err(if t.permits_transport_fallback() { u } else { t }),
            }
        };
        Ok(choices)
    }

    /// Wait until the current tunnel fails. A healthy carrier is never
    /// replaced merely because another transport may now be available.
    /// On return the packet device is retained and the old tasks are joined.
    pub async fn watch(&mut self, session: &mut Session, kind: Protocol) -> Result<()> {
        if !session.carrier().is_some_and(|c| kind.matches(c)) {
            return Err(Error::InvalidConfig("no matching attached carrier".into()));
        }
        let mut events = session.subscribe();
        let mut missed = 0;
        let failure = loop {
            if matches!(
                *events.borrow_and_update(),
                Event::CarrierLost { .. } | Event::Closed
            ) {
                break None;
            }
            tokio::select! {
                changed = events.changed() => {
                    changed.map_err(|_| Error::Closed)?;
                    continue;
                }
                _ = tokio::time::sleep(Duration::from_secs(8)) => {}
            }
            if !matches!(session.snapshot(), Event::Running) {
                continue;
            }
            let result = timeout(Duration::from_secs(5), session.probe_carrier())
                .await
                .unwrap_or(Err(Error::Timeout("VPN health check")));
            match result {
                Ok(()) => missed = 0,
                Err(e) if !e.permits_transport_fallback() => break Some(e),
                Err(e) => {
                    missed += 1;
                    if missed >= 2 {
                        break Some(e);
                    }
                }
            }
        };
        let joined = session.detach().await;
        // Never mask a terminal protocol error with a concurrent timeout.
        let error = match failure {
            Some(e) if !e.permits_transport_fallback() => return Err(e),
            other => joined.or(other).unwrap_or(Error::Closed),
        };
        if error.permits_transport_fallback() {
            self.fail(kind);
            Ok(())
        } else {
            Err(error)
        }
    }
}

async fn attach_one(session: &mut Session, carrier: Carrier) -> Result<()> {
    let result = timeout(crate::DEADLINE, async {
        session.recover(carrier).await?;
        let mut events = session.subscribe();
        loop {
            match *events.borrow_and_update() {
                Event::Running => return Ok(()),
                Event::Closed | Event::CarrierLost { .. } => return Err(Error::Closed),
                _ => {}
            }
            events.changed().await.map_err(|_| Error::Closed)?;
        }
    })
    .await
    .unwrap_or(Err(Error::Timeout("VPN configuration")));
    if let Err(e) = result {
        return Err(session.detach().await.unwrap_or(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn history_expires_without_flapping() {
        let mut auto = Auto::default();
        auto.fail(Protocol::H3);
        assert_eq!(auto.preferred(), Some(Protocol::H2));
        tokio::time::advance(COOLDOWN).await;
        assert_eq!(auto.preferred(), None);
        auto.fail(Protocol::H2);
        auto.reset();
        assert_eq!(auto.preferred(), None);
        assert_eq!(
            choose(Duration::from_millis(80), Duration::from_millis(90)),
            Protocol::H3
        );
        assert_eq!(
            choose(Duration::from_millis(80), Duration::from_millis(160)),
            Protocol::H2
        );
    }
}
