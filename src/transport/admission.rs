//! A fresh observation belongs to one authenticated terminal or transfer
//! generation. Neither ordinary WebSocket traffic nor a database queue can
//! extend its lifetime. Legacy peers never exchange these status frames.

use super::{LinkResult, Socket, Transport};
use dn7_protocol::admission::v1::{STALE, State};
use futures_util::StreamExt;
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

#[derive(Clone)]
pub(crate) struct Admission(Option<Arc<Mutex<Last>>>);

/// Observed on one connected generation. This is not an authorization,
/// capacity check, lease or promise of available bandwidth.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Signal {
    Legacy,
    Ready,
    Stale,
    Stopped,
}

#[derive(Clone, Copy)]
enum Last {
    Ready(Instant),
    Stopped,
}

impl Admission {
    pub(crate) fn legacy() -> Self {
        Self(None)
    }

    fn first(frame: Message, now: Instant) -> LinkResult<Self> {
        let Message::Text(text) = frame else {
            return Err("expected initial admission status".into());
        };
        let last = match State::parse(&text) {
            Some(State::Ready) => Last::Ready(now),
            Some(State::Stopped) => Last::Stopped,
            None => return Err("invalid initial admission status".into()),
        };
        Ok(Self(Some(Arc::new(Mutex::new(last)))))
    }

    pub(crate) fn allows(&self) -> bool {
        self.allows_at(Instant::now())
    }

    fn allows_at(&self, now: Instant) -> bool {
        matches!(self.signal_at(now), Signal::Legacy | Signal::Ready)
    }

    pub(crate) fn signal(&self) -> Signal {
        self.signal_at(Instant::now())
    }

    fn signal_at(&self, now: Instant) -> Signal {
        let Some(last) = &self.0 else {
            return Signal::Legacy;
        };
        let Ok(value) = last.lock() else {
            return Signal::Stopped;
        };
        match *value {
            Last::Ready(t) if now.checked_duration_since(t).is_some_and(|age| age < STALE) => {
                Signal::Ready
            }
            Last::Ready(_) => Signal::Stale,
            Last::Stopped => Signal::Stopped,
        }
    }

    /// Consume only negotiated status. Everything else must still pass the
    /// original strict business decoder. A stopped generation stays closed.
    pub(crate) fn observe(&self, text: &str) -> LinkResult<bool> {
        self.observe_at(text, Instant::now())
    }

    fn observe_at(&self, text: &str, now: Instant) -> LinkResult<bool> {
        let Some(state) = State::parse(text) else {
            return Ok(false);
        };
        let Some(last) = &self.0 else {
            return Err("unsolicited admission state".into());
        };
        let mut value = last.lock().map_err(|_| "admission status unavailable")?;
        if let Last::Ready(at) = *value {
            match state {
                State::Ready if now >= at => *value = Last::Ready(now),
                State::Ready => return Err("out-of-order admission status".into()),
                State::Stopped => *value = Last::Stopped,
            }
        }
        Ok(true)
    }
}

impl Transport<()> {
    /// Both business listeners put a single timeout around TLS, the upgrade
    /// and the initial status. Only a complete exchange can displace a link.
    pub(crate) async fn accept_business(
        &self,
        stream: TcpStream,
        max: usize,
    ) -> LinkResult<(Socket, Admission)> {
        let (mut socket, (), negotiated) = self.upgrade(stream, max, true).await?;
        let admission = if negotiated {
            let frame = socket.next().await.ok_or("missing initial admission")??;
            Admission::first(frame, Instant::now())?
        } else {
            Admission::legacy()
        };
        Ok((socket, admission))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn delayed_registration_and_ordinary_traffic_cannot_refresh_admission() -> LinkResult<()> {
        let t = Instant::now();
        let incoming = Admission::first(Message::text(State::Ready.wire()), t)?;
        let registry = incoming.clone();
        assert!(registry.allows());
        assert!(!registry.allows_at(t - Duration::from_nanos(1)));
        assert!(registry.allows_at(t + STALE - Duration::from_nanos(1)));
        assert!(!incoming.observe_at("{}", t + STALE)?);
        assert_eq!(
            registry.signal_at(t + STALE - Duration::from_nanos(1)),
            Signal::Ready
        );
        assert_eq!(registry.signal_at(t + STALE), Signal::Stale);
        assert!(!registry.allows_at(t + STALE));
        assert!(!registry.allows_at(t + STALE * 2));
        assert!(incoming.observe_at(State::Ready.wire(), t + STALE * 2)?);
        assert!(registry.allows_at(t + STALE * 2));
        assert!(incoming.observe_at(State::Ready.wire(), t).is_err());
        assert!(!registry.allows_at(t + STALE * 3));
        Ok(())
    }

    #[test]
    fn stop_is_irreversible_and_scoped_to_one_link() -> LinkResult<()> {
        let t = Instant::now();
        let first = Admission::first(Message::text(State::Ready.wire()), t)?;
        let next = Admission::first(Message::text(State::Ready.wire()), t)?;
        let closed = Admission::first(Message::text(State::Stopped.wire()), t)?;
        assert!(first.observe(State::Stopped.wire())?);
        for stopped in [&first, &closed] {
            assert!(!stopped.allows());
            assert_eq!(stopped.signal(), Signal::Stopped);
            assert!(stopped.observe(State::Ready.wire())?);
            assert!(stopped.observe(State::Stopped.wire())?);
            assert!(!stopped.allows());
        }
        assert!(next.allows());
        Ok(())
    }

    #[test]
    fn initial_status_is_required_only_after_explicit_agreement() -> LinkResult<()> {
        let legacy = Admission::legacy();
        assert!(legacy.allows_at(Instant::now() + STALE * 2));
        assert!(!legacy.observe("{}")?);
        assert!(legacy.observe(State::Ready.wire()).is_err());
        for frame in [
            Message::text("{}"),
            Message::text(format!("{} ", State::Ready.wire())),
            Message::binary(State::Ready.wire().as_bytes()),
            Message::Ping(Default::default()),
            Message::Pong(Default::default()),
            Message::Close(None),
        ] {
            assert!(Admission::first(frame, Instant::now()).is_err());
        }
        Ok(())
    }
}
