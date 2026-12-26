//! Validate the raw request line before HTTP URI parsing discards a fragment.
//! Tungstenite still owns the WebSocket handshake and all protocol frames.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use dn7_protocol::handshake::MAX_UPGRADE_BYTES as LIMIT;

struct Header {
    request: String,
    seen: usize,
    tail: u32,
    complete: bool,
}

impl Header {
    fn new(path: &str) -> Self {
        Self {
            request: format!("GET {path} HTTP/1.1\r\n"),
            seen: 0,
            tail: 0,
            complete: false,
        }
    }

    fn check(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.complete {
            return Ok(());
        }
        for &b in bytes {
            let cr = self.tail as u8 == b'\r';
            if self.seen >= LIMIT
                || self
                    .request
                    .as_bytes()
                    .get(self.seen)
                    .is_some_and(|expected| *expected != b)
                || cr != (b == b'\n')
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.tail = (self.tail << 8) | u32::from(b);
            self.seen += 1;
            if self.tail == u32::from_be_bytes(*b"\r\n\r\n") {
                self.complete = true;
                break;
            }
        }
        Ok(())
    }
}

pub(crate) struct Checked<S> {
    headers: Header,
    io: S,
}

impl<S> Checked<S> {
    pub(super) fn new(io: S, path: &str) -> Self {
        Self {
            headers: Header::new(path),
            io,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Checked<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let offset = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        let result = this.headers.check(&buf.filled()[offset..]);
        if result.is_err() {
            buf.set_filled(offset)
        }
        Poll::Ready(result)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Checked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literal_path_and_header_bound_hold_across_split_reads() {
        const PATH: &str = "/relay/v1/control";
        const REQUEST: &[u8] = b"GET /relay/v1/control HTTP/1.1\r\n";
        let mut headers = Header::new(PATH);
        for byte in REQUEST {
            headers.check(&[*byte]).unwrap();
        }
        headers.check(b"Host: localhost\r\n\r").unwrap();
        headers.check(b"\n\x00\x01\n").unwrap();
        assert!(headers.complete);
        for wrong in [
            "GET /relay/v1/control#fragment HTTP/1.1\r\n",
            "GET /relay/v1/control?x=1 HTTP/1.1\r\n",
            "GET /relay/v1/control HTTP/1.1\n",
            "POST /relay/v1/control HTTP/1.1\r\n",
        ] {
            assert!(Header::new(PATH).check(wrong.as_bytes()).is_err());
        }
        let mut full = Header::new(PATH);
        full.check(REQUEST).unwrap();
        assert!(full.check(&[b'a'; LIMIT]).is_err());
    }
}
