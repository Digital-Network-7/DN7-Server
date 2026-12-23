//! A business permission may be fenced by several independent authorities.
//! Only a reply whose socket write has never been polled can be replaced
//! by a correlated denial while keeping the other multiplexed tasks alive.
use super::{Gate, LinkResult, Socket, Validity, deliver};
use futures_util::{SinkExt, StreamExt, stream::FuturesUnordered};
use std::{
    future::poll_fn,
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{sync::watch, time::timeout};
use tokio_tungstenite::tungstenite::Message as Frame;

const WRITE: Duration = Duration::from_secs(5);
#[derive(Default)]
pub(crate) struct Guards(Vec<Gate>);
impl Guards {
    pub fn new(business: Option<Gate>, meter: Option<Gate>) -> Self {
        let mut out = Self::default();
        if let Some(g) = business {
            out.0.push(g);
            out.0.extend(meter);
        }
        out
    }
    async fn authorized<T>(&self, send: impl Future<Output = T>) -> Option<T> {
        if self.0.is_empty() {
            return Some(send.await);
        }
        let mut stops: FuturesUnordered<_> =
            self.0
                .iter()
                .map(|g| {
                    let mut stopped = g.stopped.clone();
                    let mut validity = g.validity;
                    validity.deadline = validity.deadline.min(g.until);
                    async move {
                        deliver(&mut stopped, validity, None, std::future::pending::<()>()).await
                    }
                })
                .collect();
        let mut write = std::pin::pin!(send);
        let checked = poll_fn(move |cx| {
            let now = Instant::now();
            if self.0.iter().all(|g| {
                g.validity.live(now) && g.until > now && g.stopped.has_changed().is_ok_and(|v| !v)
            }) {
                write.as_mut().poll(cx).map(Some)
            } else {
                Poll::Ready(None)
            }
        });
        tokio::select! {
            biased;
            _=stops.next()=>None,
            result=checked=>result,
        }
    }
    pub async fn send(
        self,
        channel: &mut watch::Receiver<()>,
        peer: Validity,
        socket: &mut Socket,
        frame: Frame,
        reject: impl FnOnce() -> LinkResult<Frame>,
    ) -> LinkResult<()> {
        let mut polled = false;
        let outcome = deliver(
            channel,
            peer,
            None,
            self.authorized(async {
                polled = true;
                timeout(WRITE, socket.send(frame)).await
            }),
        )
        .await;
        match outcome {
            Some(Some(result)) => {
                result??;
                Ok(())
            }
            Some(None) if !polled => {
                let frame = reject()?;
                let Some(result) =
                    deliver(channel, peer, None, timeout(WRITE, socket.send(frame))).await
                else {
                    return Err("business channel closed".into());
                };
                result??;
                Ok(())
            }
            _ => Err("interrupted business reply".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task() -> (watch::Sender<()>, Gate) {
        let (sender, stopped) = watch::channel(());
        let validity = Validity::seconds(0, 4_102_444_800).unwrap();
        (
            sender,
            Gate {
                validity,
                until: Instant::now() + Duration::from_secs(10),
                stopped,
            },
        )
    }

    #[tokio::test]
    async fn each_authority_independently_stops_a_delayed_positive_reply() {
        for meter_lost in [true, false] {
            let (business, a) = task();
            let (meter, b) = task();
            let guards = Guards::new(Some(a), Some(b));
            if meter_lost {
                drop(meter)
            } else {
                drop(business)
            }
            assert!(
                guards
                    .authorized(async { panic!("stale response polled") })
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn an_interrupted_send_cannot_resume_after_the_other_task_renews() {
        let (_business, a) = task();
        let (meter, b) = task();
        let guards = Guards::new(Some(a), Some(b));
        let mut polled = false;
        let write = async {
            polled = true;
            drop(meter);
            std::future::pending::<()>().await
        };
        let result = timeout(Duration::from_secs(1), guards.authorized(write))
            .await
            .unwrap();
        assert!(polled);
        assert!(result.is_none());
    }
}
