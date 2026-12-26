//! Last boundary between a committed authorization and a socket write.
//! Any interrupted send may have written part of a frame. The caller must
//! drop the socket instead of resuming the write on this or another channel.
use super::Validity;
use std::{future::poll_fn, task::Poll, time::Instant};
use tokio::sync::watch;

pub(crate) struct Gate {
    pub stopped: watch::Receiver<()>,
    pub until: Instant,
    pub validity: Validity,
}

pub(crate) async fn deliver<T>(
    connection: &mut watch::Receiver<()>,
    peer: Validity,
    gate: Option<Gate>,
    send: impl Future<Output = T>,
) -> Option<T> {
    let (mut stopped, validity, deadline) = match gate {
        Some(gate) => {
            let validity = gate.validity.intersect(peer);
            (
                Some(gate.stopped),
                validity,
                validity.deadline().min(gate.until),
            )
        }
        None => (None, peer, peer.deadline()),
    };
    tokio::select! {
        biased;
        _=connection.changed()=>None,
        _=async{
            if let Some(gate)=stopped.as_mut(){let _=gate.changed().await;}
            else{std::future::pending::<()>().await}
        }=>None,
        result=while_valid(validity.cap(deadline),send)=>result,
    }
}

/// Check both clocks before every poll, including when an I/O operation
/// resumes after waiting. Cancellation drops the entire operation.
pub(crate) async fn while_valid<T>(validity: Validity, work: impl Future<Output = T>) -> Option<T> {
    let mut work = std::pin::pin!(work);
    let deadline = validity.deadline();
    let guarded = poll_fn(move |cx| {
        let now = Instant::now();
        if now >= deadline || !validity.live(now) {
            Poll::Ready(None)
        } else {
            work.as_mut().poll(cx).map(Some)
        }
    });
    tokio::select! {
        biased;
        _=tokio::time::sleep_until(deadline.into())=>None,
        result=guarded=>result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    fn valid() -> Validity {
        Validity::seconds(0, 4_102_444_800).unwrap()
    }
    #[tokio::test]
    async fn delayed_database_reply_skips_the_socket_after_credential_expiry() {
        let (_hold, mut channel) = watch::channel(());
        let expired = valid().cap(Instant::now());
        let skipped = deliver(&mut channel, expired, None, async {
            panic!("must not write")
        })
        .await;
        assert!(skipped.is_none());
    }
    #[tokio::test]
    async fn stalled_send_stops_at_certificate_expiry_or_explicit_revocation() {
        for revoke in [true, false] {
            let (_hold, mut channel) = watch::channel(());
            let (stop, rx) = watch::channel(());
            let mut peer = valid();
            if !revoke {
                peer = peer.cap(Instant::now() + Duration::from_millis(20));
            }
            let gate = Gate {
                stopped: rx,
                until: valid().deadline(),
                validity: valid(),
            };
            let send = async move {
                if revoke {
                    drop(stop);
                }
                std::future::pending::<()>().await
            };
            let result = timeout(
                Duration::from_secs(1),
                deliver(&mut channel, peer, Some(gate), send),
            )
            .await
            .unwrap();
            assert!(result.is_none());
        }
    }
}
