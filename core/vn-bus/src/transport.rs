// SPDX-License-Identifier: MIT OR Apache-2.0
//! Frame sinks and sources: the only place the in-process and the stream (UDS + mTLS) buses differ.
//!
//! Both deliver whole frames to the same receive pipeline ([`crate::link`]) and both treat a bad `len` prefix as
//! fatal, so a hostile peer sees the same behaviour on either bus.

use std::io;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::frame::{FrameError, LEN_PREFIX_LEN, check_len_prefix};

/// Which transport a link runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// In-process channel (serialize-always; identity attached by the bus).
    InProcess,
    /// Unix domain socket with mTLS (cluster of one: inherited descriptors, B6).
    Uds,
    /// Any other mTLS byte stream (TCP across hosts from M3).
    Stream,
}

/// Why a source stopped.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SourceError {
    /// Orderly end of stream / channel closed.
    #[error("end of stream")]
    Eof,
    /// I/O error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The byte stream cannot be re-synchronised.
    #[error(transparent)]
    Framing(FrameError),
}

/// Read side.
pub(crate) enum Source {
    /// In-process: each channel item is one frame.
    Channel {
        /// The channel.
        rx: mpsc::Receiver<Bytes>,
        /// The link's maximum frame size.
        max_frame_len: usize,
    },
    /// Byte stream with `len`-prefixed frames.
    Stream(StreamSource),
}

impl Source {
    /// The next whole frame. Cancel-safe: partial reads stay buffered.
    pub(crate) async fn next_frame(&mut self) -> Result<Bytes, SourceError> {
        match self {
            Source::Channel { rx, max_frame_len } => {
                let frame = rx.recv().await.ok_or(SourceError::Eof)?;
                // Same framing rule as the stream: the prefix must be valid and equal the delivered length.
                let prefix = frame
                    .get(..LEN_PREFIX_LEN)
                    .and_then(|s| <[u8; 4]>::try_from(s).ok())
                    .ok_or(SourceError::Framing(FrameError::Truncated {
                        len: frame.len(),
                    }))?;
                let total =
                    check_len_prefix(prefix, *max_frame_len).map_err(SourceError::Framing)?;
                if total != frame.len() {
                    return Err(SourceError::Framing(FrameError::LengthMismatch {
                        declared: total,
                        actual: frame.len(),
                    }));
                }
                Ok(frame)
            }
            Source::Stream(s) => s.next_frame().await,
        }
    }
}

/// A buffered, bounded frame reader over a byte stream.
pub(crate) struct StreamSource {
    io: Box<dyn AsyncRead + Send + Unpin>,
    buf: BytesMut,
    max_frame_len: usize,
}

/// Read granularity when no frame length is known yet.
const READ_CHUNK: usize = 16 * 1024;

impl StreamSource {
    pub(crate) fn new(io: Box<dyn AsyncRead + Send + Unpin>, max_frame_len: usize) -> Self {
        Self {
            io,
            buf: BytesMut::with_capacity(READ_CHUNK),
            max_frame_len,
        }
    }

    async fn next_frame(&mut self) -> Result<Bytes, SourceError> {
        loop {
            let want = match self
                .buf
                .get(..LEN_PREFIX_LEN)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
            {
                Some(prefix) => {
                    let total = check_len_prefix(prefix, self.max_frame_len)
                        .map_err(SourceError::Framing)?;
                    if self.buf.len() >= total {
                        return Ok(self.buf.split_to(total).freeze());
                    }
                    total.saturating_sub(self.buf.len())
                }
                None => READ_CHUNK,
            };
            // Never buffer more than one maximum frame plus one read chunk.
            self.buf.reserve(want.min(self.max_frame_len));
            let n = self.io.read_buf(&mut self.buf).await?;
            if n == 0 {
                return Err(SourceError::Eof);
            }
        }
    }
}

/// Write side.
pub(crate) enum Sink {
    /// In-process channel (bounded: models the socket buffer).
    Channel(mpsc::Sender<Bytes>),
    /// Byte stream.
    Stream(Box<dyn AsyncWrite + Send + Unpin>),
}

impl Sink {
    pub(crate) async fn write(&mut self, frame: &Bytes) -> io::Result<()> {
        match self {
            Sink::Channel(tx) => tx
                .send(frame.clone())
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe)),
            Sink::Stream(w) => w.write_all(frame).await,
        }
    }

    pub(crate) async fn flush(&mut self) -> io::Result<()> {
        match self {
            Sink::Channel(_) => Ok(()),
            Sink::Stream(w) => w.flush().await,
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        if let Sink::Stream(w) = self {
            let _ = w.shutdown().await;
        }
    }
}
