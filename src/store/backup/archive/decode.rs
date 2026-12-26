//! A single, bounded canonical decoder for plain restores and encrypted
//! chain rehearsals. Do not expose a result until the entire container,
//! including the final tag and both content digests, has passed.
use super::*;
use std::io;
use zeroize::Zeroizing;

fn parse<T: serde::de::DeserializeOwned + Serialize>(line: &[u8]) -> Result<T> {
    // Exact re-encoding also rejects duplicate fields, surrogate substitutions,
    // alternate representations, and trailing bytes.
    let row = serde_json::from_slice(line).map_err(|_| Error::Integrity)?;
    require(encode(&row)? == line)?;
    Ok(row)
}

struct Decoder<'a> {
    manifest: &'a Manifest,
    pending: Zeroizing<Vec<u8>>,
    inventory: Option<Inventory>,
    bytes: u64,
}

impl<'a> Decoder<'a> {
    fn new(manifest: &'a Manifest) -> Self {
        Self {
            manifest,
            pending: Zeroizing::new(Vec::with_capacity(LINE)),
            inventory: None,
            bytes: 0,
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(chunk.len() as u64)
            .ok_or(Error::Limit)?;
        require(self.bytes <= MAX_BYTES)?;
        for part in chunk.split_inclusive(|b| *b == b'\n') {
            require(part.len() <= LINE - self.pending.len())?;
            self.pending.extend_from_slice(part);
            if !part.ends_with(b"\n") {
                require(self.pending.len() < LINE)?;
                continue;
            }
            if let Some(inv) = self.inventory.as_mut() {
                advance(inv, &parse(&self.pending)?, &self.pending)?;
            } else {
                let h: Header = parse(&self.pending)?;
                require(h.batch == self.manifest.batch)?;
                self.inventory = Some(h.inventory()?);
            }
            self.pending.clear();
        }
        Ok(())
    }
    fn finish(self) -> Result<Inventory> {
        require(self.pending.is_empty())?;
        let mut inv = self.inventory.ok_or(Error::Integrity)?;
        let span = inv.range.as_mut().ok_or(Error::Integrity)?;
        // The seal is authenticated manifest metadata. A standalone check
        // cannot infer a database history from the event number alone.
        span.seal = self.manifest.inventory.range.ok_or(Error::Integrity)?.seal;
        span.validate_seal(inv.schema)?;
        require(inv.records > 0 && inv == self.manifest.inventory)?;
        Ok(inv)
    }
}

impl Write for Decoder<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.feed(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(in crate::store::backup) fn verify(path: &Path, m: &Manifest) -> Result<Inventory> {
    let mut file = private::open(path)?;
    require(file.metadata()?.len() <= MAX_BYTES)?;
    let mut reader = Decoder::new(m);
    let mut buf = [0; 8192];
    loop {
        let n = match file.read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if n == 0 {
            break;
        }
        reader.feed(&buf[..n])?;
    }
    reader.finish()
}

pub(in crate::store::backup) fn verify_blob(
    key: &orion::aead::SecretKey,
    m: &Manifest,
    path: &Path,
) -> Result<()> {
    let file = private::open(path)?;
    require(
        m.batch.kind == Kind::Metering
            && m.plain_bytes <= MAX_BYTES
            && file.metadata()?.len() == m.stored_bytes,
    )?;
    let mut reader = Decoder::new(m);
    super::super::envelope::open(key, m, file, &mut reader)?;
    reader.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::Environment;

    #[test]
    fn arbitrary_chunk_boundaries_preserve_framing_and_resource_limits() {
        let batch = Batch {
            environment: Environment::Test,
            dataset: Uuid::new_v4(),
            id: Uuid::new_v4(),
            kind: Kind::Metering,
            created_ms: 42,
        };
        let head = Header {
            format: 2,
            schema: 31,
            batch,
            legacy_task: 1,
            legacy_control: 1,
            from: Cursor::Receipts(0, 0),
            previous: None,
        };
        let frame = Frame {
            event: None,
            utc_day: None,
            share: Share {
                allocation: Uuid::new_v4(),
                control: Uuid::new_v4(),
                owner: Uuid::new_v4(),
                period: 123,
            },
            rows: Rows::Receipts {
                task: 1,
                task_id: Uuid::new_v4(),
                kind: "terminal".into(),
                max_bytes: None,
                proofs: (1..=64).map(|seq| (seq, [255; 32])).collect(),
            },
        };
        let mut inv = head.inventory().unwrap();
        let encoded = encode(&frame).unwrap();
        advance(&mut inv, &frame, &encoded).unwrap();
        let mut data = encode(&head).unwrap();
        data.extend(encoded);
        let m = Manifest {
            version: 1,
            batch,
            inventory: inv,
            plain_bytes: data.len() as u64,
            plain_sha256: [0; 32],
            stored_bytes: 1,
            stored_sha256: [0; 32],
        };
        for step in [1, 2, 31, 4096, 8192, LINE] {
            let mut d = Decoder::new(&m);
            for part in data.chunks(step) {
                d.write_all(part).unwrap();
            }
            assert_eq!(d.finish().unwrap(), inv);
        }
        let mut truncated = Decoder::new(&m);
        truncated.feed(&data[..data.len() - 1]).unwrap();
        assert_eq!(truncated.finish(), Err(Error::Integrity));
        let mut oversized = Decoder::new(&m);
        oversized.feed(&vec![b'x'; LINE - 1]).unwrap();
        assert_eq!(oversized.feed(b"x"), Err(Error::Integrity));
        let mut too_large = Decoder::new(&m);
        too_large.bytes = MAX_BYTES;
        assert_eq!(too_large.feed(b"\n"), Err(Error::Integrity));
        // Object shape and canonical encoding remain mandatory on both paths.
        for bad in [b"[]\n".as_slice(), b"{}\n", b"\n"] {
            assert_eq!(Decoder::new(&m).feed(bad), Err(Error::Integrity));
        }
        let mut extra = Decoder::new(&m);
        extra.feed(&data).unwrap();
        assert_eq!(extra.feed(&data), Err(Error::Integrity));
    }
}
