//! Evidence that an independently enumerated prefix is contiguous. This
//! cannot establish the position of an unavailable source database.
use super::*;

#[derive(Default)]
pub(in crate::store::backup) struct Chain {
    prior: Option<Manifest>,
    receipts: u64,
    renewals: u64,
    undated: u64,
}

impl Chain {
    // Call only after fully authenticating and decoding this batch.
    pub(in crate::store::backup) fn append(&mut self, m: Manifest) -> Result<()> {
        let span = m.inventory.range.ok_or(Error::Integrity)?;
        require(m.batch.kind == Kind::Metering && m.inventory.records > 0)?;
        span.validate_seal(m.inventory.schema)?;
        if matches!(span.to, Cursor::Events(_)) && span.seal.is_none() {
            // Legacy event packs remain independently restorable. The
            // branch on which their events were sealed cannot be proved.
            return Err(Error::Schema);
        }
        if let Some(prior) = self.prior {
            let old = prior.inventory.range.ok_or(Error::Integrity)?;
            require(
                prior.batch.environment == m.batch.environment
                    && prior.batch.dataset == m.batch.dataset
                    && prior.batch.id != m.batch.id
                    && prior.inventory.schema <= m.inventory.schema
                    && old.legacy_task == span.legacy_task
                    && old.legacy_control == span.legacy_control
                    && span.previous == Some(prior.stored_sha256)
                    && span.from == old.to,
            )?;
            if let Some(last) = old.seal {
                let Cursor::Events(end) = span.to else {
                    return Err(Error::Integrity);
                };
                let seal = span.seal.ok_or(Error::Integrity)?;
                // One seal can cover several small export batches. Once
                // crossed, its identifier cannot be extended to more rows.
                require(if end <= last.through_event {
                    seal == last
                } else {
                    seal.through_event > last.through_event && seal.id != last.id
                })?;
            }
        } else {
            require(span.previous.is_none() && span.from == Cursor::Receipts(0, 0))?;
        }
        self.receipts = self
            .receipts
            .checked_add(span.receipts)
            .ok_or(Error::Limit)?;
        self.renewals = self
            .renewals
            .checked_add(span.renewals)
            .ok_or(Error::Limit)?;
        self.undated = self.undated.checked_add(span.undated).ok_or(Error::Limit)?;
        self.prior = Some(m);
        Ok(())
    }
    pub(in crate::store::backup) fn counts(&self) -> (u64, u64, u64) {
        (self.receipts, self.renewals, self.undated)
    }
}
