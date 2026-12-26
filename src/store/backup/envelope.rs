//! A sealed manifest is the commit record. It binds the snapshot identity,
//! inventory and both SHA-256 values. No ciphertext is accepted on its own.
use super::{Batch, Error, Inventory, Manifest, Result};
use flate2::{Compression, read::GzEncoder, write::GzDecoder};
use orion::aead::{
    self, SecretKey,
    streaming::{ABYTES, Nonce, StreamOpener, StreamSealer, StreamTag},
};
use ring::digest::{Context, SHA256};
use std::io::{Read, Write};

const MAGIC: &[u8; 8] = b"DN7BAK01";
const BLOCK: usize = 128 * 1024;
const NONCE: usize = 24;
pub(super) const MAX_MANIFEST: usize = 4096;

impl Manifest {
    pub(super) fn serialize(&self, key: &SecretKey) -> Result<Vec<u8>> {
        let data = serde_json::to_vec(self).map_err(|_| Error::Integrity)?;
        let bytes = aead::seal(key, &data)?;
        if bytes.len() > MAX_MANIFEST {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    pub(super) fn parse(
        key: &SecretKey,
        bytes: &[u8],
        expected: Batch,
        limit: u64,
    ) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST {
            return Err(Error::Limit);
        }
        let value: Self =
            crate::json::read(&aead::open(key, bytes)?).map_err(|_| Error::Integrity)?;
        let inv = value.inventory;
        if value.version != 1
            || value.batch != expected
            || expected.id.is_nil()
            || expected.dataset.is_nil()
            || expected.created_ms <= 0
            || inv.schema == 0
            || inv.first_ms.is_some() != inv.last_ms.is_some()
            || inv.last_ms < inv.first_ms
            || inv.first_ms.is_some_and(|ms| ms < 0)
        {
            return Err(Error::Integrity);
        }
        if value.plain_bytes == 0
            || value.plain_bytes > limit
            || value.stored_bytes == 0
            || value.stored_bytes > stored_limit(value.plain_bytes)?
        {
            return Err(Error::Limit);
        }
        Ok(value)
    }
}

pub(super) fn stored_limit(limit: u64) -> Result<u64> {
    limit
        .checked_add(limit / 16)
        .and_then(|n| n.checked_add(BLOCK as u64))
        .ok_or(Error::Limit)
}

// Bound the decoded size inside Write, before handing a decompression
// buffer to the file system. Hash only the bytes actually written.
struct Checked<T> {
    inner: T,
    count: u64,
    limit: u64,
    sha: Context,
}
impl<T> Checked<T> {
    fn new(inner: T, limit: u64) -> Self {
        Self {
            inner,
            count: 0,
            limit,
            sha: Context::new(&SHA256),
        }
    }
    fn finish(self) -> (u64, [u8; 32]) {
        (
            self.count,
            self.sha.finish().as_ref().try_into().expect("SHA-256"),
        )
    }
}
impl<T: Read> Read for Checked<T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n as u64 > self.limit - self.count {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        self.sha.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
}
impl<T: Write> Write for Checked<T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() as u64 > self.limit - self.count {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let n = self.inner.write(buf)?;
        self.sha.update(&buf[..n]);
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn frame(
    out: &mut impl Write,
    sealer: &mut StreamSealer,
    bytes: &[u8],
    tag: StreamTag,
) -> Result<()> {
    let sealed = sealer.seal_chunk(bytes, &tag)?;
    let size = u32::try_from(sealed.len()).map_err(|_| Error::Limit)?;
    out.write_all(&size.to_be_bytes())?;
    out.write_all(&sealed)?;
    Ok(())
}

pub(super) fn seal(
    key: &SecretKey,
    batch: Batch,
    inventory: Inventory,
    input: impl Read,
    output: impl Write,
    limit: u64,
) -> Result<Manifest> {
    let mut compressed = GzEncoder::new(Checked::new(input, limit), Compression::fast());
    let mut out = Checked::new(output, stored_limit(limit)?);
    let (mut sealer, nonce) = StreamSealer::new(key)?;
    out.write_all(MAGIC)?;
    out.write_all(nonce.as_ref())?;
    let mut buf = vec![0; BLOCK];
    loop {
        let n = compressed.read(&mut buf)?;
        if n == 0 {
            break;
        }
        frame(&mut out, &mut sealer, &buf[..n], StreamTag::Message)?;
    }
    frame(
        &mut out,
        &mut sealer,
        batch.id.as_bytes(),
        StreamTag::Finish,
    )?;
    out.flush()?;
    let (plain_bytes, plain_sha256) = compressed.into_inner().finish();
    let (stored_bytes, stored_sha256) = out.finish();
    Ok(Manifest {
        version: 1,
        batch,
        inventory,
        plain_bytes,
        plain_sha256,
        stored_bytes,
        stored_sha256,
    })
}

/// The caller uses a fresh private file and may publish only on success.
pub(super) fn open(
    key: &SecretKey,
    manifest: &Manifest,
    input: impl Read,
    output: impl Write,
) -> Result<()> {
    let mut src = Checked::new(input, manifest.stored_bytes);
    let mut magic = [0u8; 8];
    src.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(Error::Integrity);
    }
    let mut nonce = [0u8; NONCE];
    src.read_exact(&mut nonce)?;
    let mut opener = StreamOpener::new(key, &Nonce::try_from(nonce.as_slice())?)?;
    let mut decoder = GzDecoder::new(Checked::new(output, manifest.plain_bytes));
    let mut buf = vec![0; BLOCK + ABYTES];
    loop {
        let mut size = [0u8; 4];
        src.read_exact(&mut size)?;
        let len = u32::from_be_bytes(size) as usize;
        if len <= ABYTES || len > buf.len() {
            return Err(Error::Integrity);
        }
        src.read_exact(&mut buf[..len])?;
        let (payload, tag) = opener.open_chunk(&buf[..len])?;
        match tag {
            StreamTag::Message => decoder.write_all(&payload)?,
            StreamTag::Finish if payload == manifest.batch.id.as_bytes() => break,
            _ => return Err(Error::Integrity),
        }
    }
    if src.read(&mut [0; 1])? != 0
        || src.finish() != (manifest.stored_bytes, manifest.stored_sha256)
        || decoder.finish()?.finish() != (manifest.plain_bytes, manifest.plain_sha256)
    {
        return Err(Error::Integrity);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
