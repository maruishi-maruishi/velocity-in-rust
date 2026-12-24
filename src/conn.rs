//! A framed Minecraft connection: length prefix, compression, encryption.
//!
//! I/O is readiness based. Buffers are borrowed from a per-thread pool only
//! while they hold data, so idle players cost almost no memory.

use crate::crypto::Cfb8;
use crate::wire::{peek_varint, put_varint, Res};
use std::cell::RefCell;
use std::io::{self, ErrorKind::WouldBlock};
use std::ops::Range;
use std::time::Instant;
use tokio::net::TcpStream;

/// Largest frame the protocol allows (3-byte length prefix).
pub const MAX_FRAME: usize = (1 << 21) - 1;
/// Largest uncompressed packet the vanilla game accepts.
const MAX_UNCOMPRESSED: usize = 1 << 23;

const BUF: usize = 64 * 1024;

thread_local! {
    static POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static ZIP: RefCell<Option<libdeflater::Compressor>> = const { RefCell::new(None) };
    static UNZIP: RefCell<Option<libdeflater::Decompressor>> = const { RefCell::new(None) };
}
pub static LEVEL: std::sync::OnceLock<i32> = std::sync::OnceLock::new();

fn pool_get() -> Vec<u8> {
    POOL.with_borrow_mut(|p| p.pop()).unwrap_or_else(|| Vec::with_capacity(BUF))
}

fn pool_put(buf: &mut Vec<u8>) {
    let mut b = std::mem::take(buf);
    if (BUF..=4 * BUF).contains(&b.capacity()) {
        b.clear();
        POOL.with_borrow_mut(|p| if p.len() < 8 { p.push(b) });
    }
}

/// Decompresses `data` and appends exactly `len` bytes to `out`.
pub fn inflate(out: &mut Vec<u8>, data: &[u8], len: usize) -> Res<()> {
    if len > MAX_UNCOMPRESSED {
        return Err("packet too large".into());
    }
    let at = out.len();
    out.resize(at + len, 0);
    let n = UNZIP
        .with_borrow_mut(|d| {
            d.get_or_insert_with(libdeflater::Decompressor::new).zlib_decompress(data, &mut out[at..])
        })
        .map_err(|e| format!("bad compressed packet: {e:?}"))?;
    if n != len { Err("bad compressed length".into()) } else { Ok(()) }
}

/// Decompresses only the first bytes of `data`; stops as soon as `out` is full.
pub fn inflate_prefix<'a>(out: &'a mut [u8], data: &[u8]) -> &'a [u8] {
    use miniz_oxide::inflate::core::{decompress, inflate_flags::*, DecompressorOxide};
    thread_local!(static PEEK: RefCell<Box<DecompressorOxide>> = RefCell::default());
    let n = PEEK.with_borrow_mut(|d| {
        d.init();
        decompress(d, data, out, 0, TINFL_FLAG_PARSE_ZLIB_HEADER | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF).2
    });
    &out[..n]
}

/// Position of one frame inside a read buffer.
pub struct Frame {
    /// The frame including its length prefix.
    pub raw: Range<usize>,
    /// Uncompressed size, or 0 if `data` is not compressed.
    pub zlen: usize,
    /// Packet id and fields, possibly compressed.
    pub data: Range<usize>,
}

/// Finds the frame starting at `pos`; `None` if it is not complete yet.
#[inline]
pub fn parse_frame(buf: &[u8], pos: usize, compressed: bool, max: usize) -> Res<Option<Frame>> {
    let Some((len, n)) = peek_varint(&buf[pos..], 3)? else { return Ok(None) };
    let (len, start) = (len as usize, pos + n);
    if len == 0 || len > max {
        return Err("bad frame length".into());
    }
    let end = start + len;
    if buf.len() < end {
        return Ok(None);
    }
    let (mut zlen, mut data) = (0, start..end);
    if compressed {
        let (z, n) = peek_varint(&buf[start..end], 5)?.ok_or("bad frame")?;
        zlen = usize::try_from(z).map_err(|_| "bad frame")?;
        data.start += n;
    }
    Ok(Some(Frame { raw: pos..end, zlen, data }))
}

/// Appends `payload` (id + fields) to `out` as one frame.
pub fn put_frame(out: &mut Vec<u8>, comp: Option<usize>, payload: &[u8]) {
    match comp {
        None => {
            put_varint(out, payload.len() as i32);
            out.extend_from_slice(payload);
        }
        Some(t) if payload.len() < t => {
            put_varint(out, payload.len() as i32 + 1);
            out.push(0);
            out.extend_from_slice(payload);
        }
        Some(_) => ZIP.with_borrow_mut(|z| {
            let z = z.get_or_insert_with(|| {
                let level = *LEVEL.get().unwrap_or(&1);
                libdeflater::Compressor::new(libdeflater::CompressionLvl::new(level).unwrap_or_default())
            });
            // Reserve a fixed 3-byte length prefix (padded varint) so that the
            // data can be compressed straight into its final position.
            let at = out.len();
            out.extend_from_slice(&[0; 3]);
            put_varint(out, payload.len() as i32);
            let body = out.len();
            out.resize(body + z.zlib_compress_bound(payload.len()), 0);
            let n = z.zlib_compress(payload, &mut out[body..]).expect("bound is sufficient");
            out.truncate(body + n);
            let len = out.len() - at - 3;
            out[at..at + 3].copy_from_slice(&[len as u8 | 0x80, (len >> 7) as u8 | 0x80, (len >> 14) as u8]);
        }),
    }
}

pub struct Conn {
    pub stream: TcpStream,
    pub rbuf: Vec<u8>,
    pub rpos: usize,
    out: Vec<u8>,
    opos: usize,
    /// Everything before this index in `out` is already encrypted.
    sealed: usize,
    pub dec: Option<Cfb8>,
    pub enc: Option<Cfb8>,
    pub comp: Option<usize>,
    pub last_read: Instant,
}

impl Conn {
    pub fn new(stream: TcpStream) -> Self {
        let _ = stream.set_nodelay(true);
        Conn {
            stream,
            rbuf: Vec::new(),
            rpos: 0,
            out: Vec::new(),
            opos: 0,
            sealed: 0,
            dec: None,
            enc: None,
            comp: None,
            last_read: Instant::now(),
        }
    }

    /// Reads what is available. `Ok(0)` means end of stream.
    pub fn try_fill(&mut self) -> io::Result<usize> {
        if self.rbuf.capacity() == 0 {
            self.rbuf = pool_get();
        }
        self.rbuf.reserve(BUF / 4);
        let old = self.rbuf.len();
        let r = self.stream.try_read_buf(&mut self.rbuf);
        match &r {
            Ok(n) if *n > 0 => {
                self.last_read = Instant::now();
                if let Some(d) = &mut self.dec {
                    d.decrypt(&mut self.rbuf[old..]);
                }
            }
            _ => self.compact(),
        }
        r
    }

    /// Drops consumed input and gives the buffer back once it is empty.
    pub fn compact(&mut self) {
        if self.rpos == self.rbuf.len() {
            pool_put(&mut self.rbuf);
        } else {
            self.rbuf.drain(..self.rpos);
        }
        self.rpos = 0;
    }

    /// Output buffer for appending whole frames.
    pub fn out(&mut self) -> &mut Vec<u8> {
        if self.out.capacity() == 0 {
            self.out = pool_get();
        }
        &mut self.out
    }

    pub fn send(&mut self, payload: &[u8]) {
        let comp = self.comp;
        put_frame(self.out(), comp, payload);
    }

    pub fn has_out(&self) -> bool {
        !self.out.is_empty()
    }

    pub fn discard_out(&mut self) {
        pool_put(&mut self.out);
        (self.opos, self.sealed) = (0, 0);
    }

    fn seal(&mut self) {
        if let Some(e) = &mut self.enc {
            e.encrypt(&mut self.out[self.sealed..]);
        }
        self.sealed = self.out.len();
    }

    /// Turns on encryption for everything sent from now on.
    pub fn set_enc(&mut self, enc: Cfb8) {
        self.seal();
        self.enc = Some(enc);
    }

    /// Writes as much as the socket takes without waiting.
    pub fn try_flush(&mut self) -> io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        self.seal();
        while self.opos < self.out.len() {
            match self.stream.try_write(&self.out[self.opos..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.opos += n,
                Err(e) if e.kind() == WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        self.discard_out();
        Ok(())
    }

    pub async fn flush(&mut self) -> Res<()> {
        loop {
            self.try_flush().map_err(|e| e.to_string())?;
            if self.out.is_empty() {
                return Ok(());
            }
            self.stream.writable().await.map_err(|e| e.to_string())?;
        }
    }

    /// Waits for one whole packet; used before the relay starts.
    pub async fn recv(&mut self, max: usize) -> Res<Vec<u8>> {
        loop {
            if let Some(f) = parse_frame(&self.rbuf, self.rpos, self.comp.is_some(), max)? {
                let data = &self.rbuf[f.data];
                let mut v = Vec::new();
                if f.zlen == 0 {
                    v.extend_from_slice(data);
                } else if f.zlen <= max {
                    inflate(&mut v, data, f.zlen)?;
                } else {
                    return Err("packet too large".into());
                }
                self.rpos = f.raw.end;
                self.compact();
                return Ok(v);
            }
            self.more().await?;
        }
    }

    /// Waits until more input has arrived.
    pub async fn more(&mut self) -> Res<()> {
        loop {
            self.stream.readable().await.map_err(|e| e.to_string())?;
            match self.try_fill() {
                Ok(0) => return Err("connection closed".into()),
                Ok(_) => return Ok(()),
                Err(e) if e.kind() != WouldBlock => return Err(e.to_string()),
                Err(_) => {}
            }
        }
    }

    /// Delivers pending output, then closes without losing it to a TCP reset.
    pub async fn close(mut self) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            if self.flush().await.is_ok() && self.stream.shutdown().await.is_ok() {
                let mut sink = [0; 1024];
                while matches!(self.stream.read(&mut sink).await, Ok(n) if n > 0) {}
            }
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_roundtrip() {
        for comp in [None, Some(256), Some(0)] {
            for size in [1usize, 255, 256, 5000, 300_000] {
                let p: Vec<u8> = (0..size).map(|i| (i * i >> 5) as u8).collect();
                let mut b = vec![0xaa];
                put_frame(&mut b, comp, &p);
                put_frame(&mut b, comp, b"next");
                let f = parse_frame(&b, 1, comp.is_some(), MAX_FRAME).unwrap().unwrap();
                let mut got = vec![];
                match f.zlen {
                    0 => got.extend_from_slice(&b[f.data.clone()]),
                    n => inflate(&mut got, &b[f.data.clone()], n).unwrap(),
                }
                assert_eq!(got, p);
                if f.zlen > 0 {
                    let mut head = [0; 17];
                    let head = inflate_prefix(&mut head, &b[f.data.clone()]);
                    assert_eq!(head, &p[..size.min(17)]);
                }
                assert!(parse_frame(&b[..f.raw.end - 1], 1, comp.is_some(), MAX_FRAME).unwrap().is_none());
                assert!(parse_frame(&b, f.raw.end, comp.is_some(), MAX_FRAME).unwrap().is_some());
            }
        }
    }

    #[test]
    fn hostile_frames_are_rejected() {
        assert!(parse_frame(&[0], 0, false, MAX_FRAME).is_err());
        assert!(parse_frame(&[0xff, 0xff, 0xff, 0xff], 0, false, MAX_FRAME).is_err());
        assert!(inflate(&mut vec![], &[1, 2, 3], 100).is_err());
        assert!(inflate(&mut vec![], &[], usize::MAX >> 1).is_err());
    }
}
