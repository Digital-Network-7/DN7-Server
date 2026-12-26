//! Apply the shared policy only to accept on an already bound socket.
use dn7_policy::accept::Backoff;
use std::io::{self, Write};
use tokio::time::{Instant, sleep_until};

pub(super) struct Accept {
    policy: Backoff,
    until: Option<Instant>,
    label: &'static str,
}

impl Accept {
    pub(super) fn new(policy: Backoff, label: &'static str) -> Self {
        Self {
            policy,
            until: None,
            label,
        }
    }

    // A sibling branch can finish while we are waiting. Keep the absolute
    // deadline on the listener until the sleep completes, across select turns.
    pub(super) async fn next<T, F: Future<Output = io::Result<T>>>(
        &mut self,
        mut accept: impl FnMut() -> F,
    ) -> io::Result<T> {
        loop {
            if let Some(until) = self.until {
                sleep_until(until).await;
                self.until = None;
            }
            match accept().await {
                Ok(connection) => {
                    if self.policy.accepted(Instant::now().into_std()) {
                        let _ = writeln!(io::stderr(), "{} listener recovered", self.label);
                    }
                    return Ok(connection);
                }
                Err(error) => {
                    let Some(retry) = self.policy.failure(&error, Instant::now().into_std()) else {
                        return Err(error);
                    };
                    self.until = Some(retry.until.into());
                    if retry.report {
                        let _ = writeln!(io::stderr(), "{} listener retry scheduled", self.label);
                    }
                }
            }
        }
    }
}
