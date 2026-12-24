use std::cmp;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{unpad_vision_block, VisionCommand, VisionError, VisionPadding};

const HEADER_LEN: usize = 5;
const USER_ID_LEN: usize = 16;
const MAX_CONTENT_LEN: usize = u16::MAX as usize;
const READ_CHUNK_LEN: usize = 8 * 1024;
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;
const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// Whether the bytes a stream has yet to return are a TCP socket's, unchanged.
///
/// A relay asks before each read. Once a stream answers [`RawRead::Socket`]
/// the relay may stop reading the stream and move the socket's bytes itself,
/// which on Linux it does in the kernel with `splice(2)`. The answer is
/// therefore a promise: nothing is buffered above the socket, and every later
/// read would have done nothing but hand the socket's bytes over.
#[cfg(target_os = "linux")]
pub enum RawRead<'a> {
    /// The stream decodes what it reads, and always will.
    Never,
    /// Bytes are still buffered above the socket, or the stream has not
    /// switched to it yet. Read once more, then ask again.
    NotYet,
    /// Everything left to read is still in this socket.
    Socket(&'a tokio::net::TcpStream),
}

pub trait VisionStreamIo: AsyncRead + AsyncWrite + Unpin {
    /// Notify the transport that direct mode can never engage on this stream,
    /// so any record-boundary read alignment kept for a lossless direct-mode
    /// unwrap can be dropped. Default: no-op.
    fn release_record_alignment(&mut self) {}

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    /// What [`poll_read_direct`](Self::poll_read_direct) reads from, when
    /// that is a bare TCP socket. Asking commits the stream to direct reads,
    /// as the first `poll_read_direct` does.
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

impl VisionStreamIo for tokio::io::DuplexStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

impl<T> VisionStreamIo for std::io::Cursor<T>
where
    std::io::Cursor<T>: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

pub struct VisionStream<S> {
    inner: S,
    user_id: [u8; USER_ID_LEN],
    padding: VisionPadding,
    pending_write: BytesMut,
    pending_write_len: usize,
    pending_direct_write_mode: bool,
    pending_end_write_mode: bool,
    raw_read: BytesMut,
    decoded_read: BytesMut,
    inbound_user_id_seen: bool,
    padding_write_mode: bool,
    direct_write_mode: bool,
    padding_read_mode: bool,
    direct_read_mode: bool,
    inner_eof: bool,
    packets_to_filter: usize,
    enable_xtls: bool,
    is_tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
    /// Bytes of the current inner TLS record that earlier writes have not
    /// covered, -1 if unknown (`tlsRecordEnd`'s `remaining`).
    record_remaining: i32,
    /// The type byte of that record, 0 when unknown.
    record_type: u8,
    /// The tail of a write that followed the last complete record boundary.
    /// It is sent after the switch to direct or unpadded mode, as Go's
    /// recursive `WriteMultiBuffer(rest)` does.
    pending_rest: BytesMut,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, user_id: [u8; USER_ID_LEN], seed: [u32; 4]) -> Self {
        Self {
            inner,
            user_id,
            padding: VisionPadding::new(user_id, seed),
            pending_write: BytesMut::new(),
            pending_write_len: 0,
            pending_direct_write_mode: false,
            pending_end_write_mode: false,
            raw_read: BytesMut::new(),
            decoded_read: BytesMut::new(),
            inbound_user_id_seen: false,
            padding_write_mode: true,
            direct_write_mode: false,
            padding_read_mode: true,
            direct_read_mode: false,
            inner_eof: false,
            packets_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
            record_remaining: 0,
            record_type: 0,
            pending_rest: BytesMut::new(),
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn queue_empty_padding_frame(&mut self) -> io::Result<()> {
        self.queue_padded_write(&[], VisionCommand::Continue, true)
    }

    fn fill_output(&mut self, output: &mut ReadBuf<'_>) -> bool {
        let len = cmp::min(output.remaining(), self.decoded_read.len());
        if len == 0 {
            return false;
        }

        output.put_slice(&self.decoded_read.split_to(len));
        true
    }

    fn queue_padded_write(
        &mut self,
        input: &[u8],
        command: VisionCommand,
        long_padding: bool,
    ) -> io::Result<()> {
        self.padding
            .pad_into_with_long_padding(input, command, long_padding, 0, &mut self.pending_write)
            .map_err(vision_to_io)
    }

    fn next_frame_len(&self) -> io::Result<Option<usize>> {
        let Some(offset) = self.next_frame_offset() else {
            return Ok(None);
        };

        if self.raw_read.len() < offset + HEADER_LEN {
            return Ok(None);
        }

        VisionCommand::try_from(self.raw_read[offset]).map_err(vision_to_io)?;
        let content_len =
            u16::from_be_bytes([self.raw_read[offset + 1], self.raw_read[offset + 2]]) as usize;
        let padding_len =
            u16::from_be_bytes([self.raw_read[offset + 3], self.raw_read[offset + 4]]) as usize;
        let frame_len = offset + HEADER_LEN + content_len + padding_len;

        if self.raw_read.len() < frame_len {
            return Ok(None);
        }

        Ok(Some(frame_len))
    }

    fn next_frame_offset(&self) -> Option<usize> {
        if self.raw_read.is_empty() {
            return None;
        }

        if self.inbound_user_id_seen {
            return Some(0);
        }

        if self.raw_read.len() < USER_ID_LEN {
            if self.user_id.starts_with(&self.raw_read) {
                return None;
            }

            return Some(0);
        }

        if self.raw_read[..USER_ID_LEN] == self.user_id {
            Some(USER_ID_LEN)
        } else {
            Some(0)
        }
    }

    fn filter_tls_packet(&mut self, packet: &[u8]) {
        if self.packets_to_filter == 0 || packet.is_empty() {
            return;
        }

        self.packets_to_filter -= 1;
        if packet.len() >= 6 {
            if packet[..TLS_SERVER_HANDSHAKE_START.len()] == TLS_SERVER_HANDSHAKE_START
                && packet[5] == TLS_HANDSHAKE_TYPE_SERVER_HELLO
            {
                self.remaining_server_hello =
                    (i32::from(packet[3]) << 8 | i32::from(packet[4])) + HEADER_LEN as i32;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if packet.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_len = packet[43] as usize;
                    let cipher_offset = 43 + session_id_len + 1;
                    if packet.len() >= cipher_offset + 2 {
                        self.cipher =
                            u16::from_be_bytes([packet[cipher_offset], packet[cipher_offset + 1]]);
                    }
                }
            } else if packet[..TLS_CLIENT_HANDSHAKE_START.len()] == TLS_CLIENT_HANDSHAKE_START
                && packet[5] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO
            {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let end = cmp::min(self.remaining_server_hello as usize, packet.len());
            self.remaining_server_hello -= packet.len() as i32;
            if packet[..end]
                .windows(TLS_13_SUPPORTED_VERSIONS.len())
                .any(|window| window == TLS_13_SUPPORTED_VERSIONS)
            {
                if self.cipher != 0 && self.cipher != TLS_AES_128_CCM_8_SHA256 {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

impl<S> VisionStream<S>
where
    S: VisionStreamIo,
{
    fn decode_next_frame(&mut self) -> io::Result<bool> {
        let Some(frame_len) = self.next_frame_len()? else {
            return Ok(false);
        };

        let frame = self.raw_read.split_to(frame_len);
        let unpadded = unpad_vision_block(&frame, &self.user_id).map_err(vision_to_io)?;
        self.inbound_user_id_seen = true;
        let command = unpadded.command;
        self.filter_tls_packet(&unpadded.payload);
        self.decoded_read.extend_from_slice(&unpadded.payload);
        if matches!(command, VisionCommand::End | VisionCommand::Direct) {
            self.padding_read_mode = false;
            self.direct_read_mode = command == VisionCommand::Direct;
            self.decoded_read.extend_from_slice(&self.raw_read.split());
            if command == VisionCommand::End {
                // The peer will never switch this stream to direct mode; the
                // transport can stop aligning reads to TLS record boundaries.
                self.inner.release_record_alignment();
            }
        }

        Ok(true)
    }

    /// Whether the rest of the download is the carrier's socket: true once
    /// the peer sent `Direct` and everything decoded before it was read.
    #[cfg(target_os = "linux")]
    pub fn raw_read(&mut self) -> RawRead<'_> {
        if !self.decoded_read.is_empty() {
            return RawRead::NotYet;
        }
        if self.direct_read_mode {
            return self.inner.raw_read_direct();
        }
        if self.padding_read_mode {
            RawRead::NotYet
        } else {
            // `End`: the carrier's own session keeps decoding to the last byte.
            RawRead::Never
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            let written =
                std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending_write))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write vision frame",
                )));
            }

            self.pending_write.advance(written);
        }

        if self.pending_direct_write_mode {
            std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.padding_write_mode = false;
            self.direct_write_mode = true;
            self.pending_direct_write_mode = false;
        } else if self.pending_end_write_mode {
            self.padding_write_mode = false;
            self.pending_end_write_mode = false;
        }

        // After the switch, the rest of a write that followed the last record
        // boundary goes out unpadded (or directly, once XTLS is enabled).
        while !self.pending_rest.is_empty() {
            let written = if self.direct_write_mode {
                std::task::ready!(
                    Pin::new(&mut self.inner).poll_write_direct(cx, &self.pending_rest)
                )?
            } else {
                std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending_rest))?
            };
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write vision rest",
                )));
            }
            self.pending_rest.advance(written);
        }

        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for VisionStream<S>
where
    S: VisionStreamIo,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.fill_output(output) || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.direct_read_mode {
            return Pin::new(&mut this.inner).poll_read_direct(cx, output);
        }
        if !this.padding_read_mode {
            return Pin::new(&mut this.inner).poll_read(cx, output);
        }

        loop {
            if this.decode_next_frame()? {
                if this.fill_output(output) || output.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                if this.direct_read_mode {
                    return Pin::new(&mut this.inner).poll_read_direct(cx, output);
                }
                if !this.padding_read_mode {
                    return Pin::new(&mut this.inner).poll_read(cx, output);
                }
                continue;
            }

            if this.inner_eof {
                return Poll::Ready(Ok(()));
            }

            let mut bytes = [0; READ_CHUNK_LEN];
            let mut read_buf = ReadBuf::new(&mut bytes);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        this.inner_eof = true;
                        if this.raw_read.is_empty() {
                            return Poll::Ready(Ok(()));
                        }

                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "incomplete vision frame",
                        )));
                    }

                    this.raw_read.extend_from_slice(filled);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for VisionStream<S>
where
    S: VisionStreamIo,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.pending_write.is_empty()
            || this.pending_direct_write_mode
            || this.pending_end_write_mode
            || !this.pending_rest.is_empty()
        {
            std::task::ready!(this.poll_drain_pending(cx))?;
        }

        if this.pending_write_len != 0 {
            let accepted_len = this.pending_write_len;
            this.pending_write_len = 0;
            return Poll::Ready(Ok(accepted_len));
        }

        if this.direct_write_mode {
            return Pin::new(&mut this.inner).poll_write_direct(cx, input);
        }
        if !this.padding_write_mode {
            return Pin::new(&mut this.inner).poll_write(cx, input);
        }

        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let accepted_len = cmp::min(input.len(), MAX_CONTENT_LEN);
        let input = &input[..accepted_len];
        this.filter_tls_packet(input);
        // Records can span writes, so end the padding on the last record
        // boundary in this write and send the rest after the switch (`rest`).
        let (end, record_remaining, record_type) =
            tls_record_end(input, this.record_remaining.max(0), this.record_type);
        this.record_remaining = record_remaining;
        this.record_type = record_type;
        let is_complete = this.is_tls && end > 0;
        let end = usize::try_from(end).unwrap_or(0).min(input.len());
        if is_complete {
            if end < input.len() {
                this.pending_rest.extend_from_slice(&input[end..]);
            }
            let head = &input[..end];
            if this.enable_xtls {
                this.queue_padded_write(head, VisionCommand::Direct, true)?;
                this.pending_direct_write_mode = true;
            } else {
                this.queue_padded_write(head, VisionCommand::End, true)?;
                this.pending_end_write_mode = true;
            }
        } else if !this.is_tls12_or_above && this.packets_to_filter <= 1 {
            this.queue_padded_write(input, VisionCommand::End, this.is_tls)?;
            this.pending_end_write_mode = true;
        } else {
            this.queue_padded_write(input, VisionCommand::Continue, this.is_tls)?;
        }
        this.pending_write_len = accepted_len;

        std::task::ready!(this.poll_drain_pending(cx))?;

        let accepted_len = this.pending_write_len;
        this.pending_write_len = 0;
        Poll::Ready(Ok(accepted_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_pending(cx))?;
        if this.direct_write_mode {
            Pin::new(&mut this.inner).poll_flush_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_flush(cx)
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_pending(cx))?;
        if this.direct_write_mode {
            Pin::new(&mut this.inner).poll_shutdown_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }
}

fn vision_to_io(error: VisionError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// `tlsRecordEnd` (Xray-core 3f47266d): walks `input` as TLS records. The
/// first `skip` bytes finish a record of type `typ` from an earlier write. It
/// returns the end of the last complete application data record (0 if there is
/// none, or if the write holds a handshake record), how many bytes of the last
/// record are still to come (-1 if `input` is not TLS records or ends inside a
/// record header) and the type of that record.
fn tls_record_end(input: &[u8], skip: i32, mut typ: u8) -> (i32, i32, u8) {
    let mut end: i32 = 0;
    let mut i = usize::try_from(skip.max(0)).unwrap_or(0);
    let mut handshake = skip > 0 && typ == 0x16;
    if skip > 0 && typ == 0x17 && i <= input.len() {
        end = skip;
    }
    while i + HEADER_LEN <= input.len() {
        typ = input[i];
        if !(0x14..=0x17).contains(&typ) || input[i + 1] != 0x03 {
            return (0, -1, 0);
        }
        handshake = handshake || typ == 0x16;
        let next = i + HEADER_LEN + (usize::from(input[i + 3]) << 8 | usize::from(input[i + 4]));
        if typ == 0x17 && next <= input.len() {
            end = i32::try_from(next).unwrap_or(i32::MAX);
        }
        i = next;
    }
    if handshake {
        end = 0;
    }
    if i < input.len() {
        return (end, -1, 0);
    }
    let remaining = i32::try_from(i as i64 - input.len() as i64).unwrap_or(i32::MAX);
    if i > input.len() {
        return (end, remaining, typ);
    }
    if i == input.len() {
        return (end, 0, typ);
    }
    (end, remaining, typ)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Xray's `TestTlsRecordEnd` (3f47266d): a test of record parsing, built
    /// from the Go test's header bytes.
    #[test]
    fn tls_record_end_tracks_boundaries_across_writes() {
        let record = |typ: u8, n: usize, fill: u8| {
            let mut r = vec![fill; 5 + n];
            r[0] = typ;
            r[1] = 3;
            r[2] = 3;
            r[3] = (n >> 8) as u8;
            r[4] = n as u8;
            r
        };
        let hs = record(0x16, 100, b'h');
        let ad = record(0x17, 100, b'a');
        let joined = |parts: &[&[u8]]| parts.concat();
        let cases = [
            ("aligned", joined(&[&ad, &ad]), 0, 0, 210, 0, 0x17),
            ("cut", joined(&[&ad, &ad[..50]]), 0, 0, 105, 55, 0x17),
            (
                "carried data",
                joined(&[&ad[60..], &ad]),
                45,
                0x17,
                150,
                0,
                0x17,
            ),
            (
                "carried data, cut",
                joined(&[&ad[60..], &ad[..50]]),
                45,
                0x17,
                45,
                55,
                0x17,
            ),
            (
                "carried handshake",
                joined(&[&hs[60..], &ad]),
                45,
                0x16,
                0,
                0,
                0x17,
            ),
            ("inside a record", ad[..50].to_vec(), 80, 0x17, 0, 30, 0x17),
            ("handshake", joined(&[&hs, &ad]), 0, 0, 0, 0, 0x17),
            ("cut header", joined(&[&ad, &ad[..3]]), 0, 0, 105, -1, 0),
            (
                "not tls",
                b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                0,
                0,
                0,
                -1,
                0,
            ),
        ];
        for (name, data, skip, typ, end, remaining, last_type) in cases {
            assert_eq!(
                tls_record_end(&data, skip, typ),
                (end, remaining, last_type),
                "{name}"
            );
        }
    }

    const USER_ID: [u8; USER_ID_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    /// Xray's `TestVisionWriterSwitchesOnBackToBackRecords` (3f47266d):
    /// records can span writes, so padding ends on the last complete record
    /// boundary in a write and the rest of that write follows the switch.
    #[tokio::test]
    async fn switches_on_back_to_back_records_across_writes() {
        let record = |typ: u8, n: usize, handshake_type: Option<u8>| {
            let mut r: Vec<u8> = (0..(5 + n)).map(|i| (i % 251) as u8).collect();
            r[0] = typ;
            r[1] = 3;
            r[2] = 3;
            r[3] = (n >> 8) as u8;
            r[4] = n as u8;
            if let Some(kind) = handshake_type {
                r[5] = kind;
            }
            r
        };
        // The client's ClientHello, then ChangeCipherSpec + Finished, then
        // full-size application data records with no pause in between. The
        // ClientHello write is what marks the stream as TLS.
        let hello = record(0x16, 100, Some(0x01));
        let mut up = record(0x14, 1, None);
        up.extend_from_slice(&record(0x17, 53, None));
        for _ in 0..8 {
            up.extend_from_slice(&record(0x17, 16401, None));
        }
        let _ = hello;

        let cases: [(&str, &[usize], usize); 3] = [
            ("first batch ends on the boundary", &[64], 64),
            ("8 KiB first batch", &[8192], 64),
            ("boundary inside a short batch", &[100], 64),
        ];
        for (name, batches, want) in cases {
            let (client, mut server) = tokio::io::duplex(1 << 20);
            let mut stream = VisionStream::new(client, USER_ID, [0, 0, 0, 0]);
            let reader = tokio::spawn(async move {
                let mut out = Vec::new();
                server.read_to_end(&mut out).await.unwrap();
                out
            });
            // As the Go test sets the traffic state directly: TLS 1.3 with
            // XTLS enabled, no packets left to filter.
            stream.enable_xtls = true;
            stream.is_tls12_or_above = true;
            stream.write_all(&hello).await.unwrap();
            stream.packets_to_filter = 0;
            let mut i = 0;
            let mut batch = 0;
            while i < up.len() {
                let n = batches
                    .get(batch)
                    .copied()
                    .unwrap_or(65_536)
                    .min(up.len() - i);
                stream.write_all(&up[i..i + n]).await.unwrap();
                i += n;
                batch += 1;
            }
            stream.shutdown().await.unwrap();
            drop(stream);
            let written = reader.await.unwrap();

            // Unpad the frames: the first has the 16-byte user id prefix.
            let mut offset = USER_ID_LEN;
            let mut content = Vec::new();
            let mut last_command = 0u8;
            while offset + HEADER_LEN <= written.len() {
                let command = written[offset];
                if command > 2 {
                    break;
                }
                let content_len =
                    u16::from_be_bytes([written[offset + 1], written[offset + 2]]) as usize;
                let padding_len =
                    u16::from_be_bytes([written[offset + 3], written[offset + 4]]) as usize;
                let total = HEADER_LEN + content_len + padding_len;
                if offset + total > written.len() {
                    break;
                }
                content.extend_from_slice(
                    &written[offset + HEADER_LEN..offset + HEADER_LEN + content_len],
                );
                last_command = command;
                offset += total;
                if command != VisionCommand::Continue as u8 {
                    break;
                }
            }
            let raw = &written[offset..];
            assert_eq!(
                last_command,
                VisionCommand::Direct as u8,
                "{name}: padding did not end with CommandPaddingDirect"
            );
            assert_eq!(
                content.len(),
                hello.len() + want,
                "{name}: padding ended at {}",
                content.len()
            );
            let mut all = content;
            all.extend_from_slice(raw);
            let mut expected = hello.clone();
            expected.extend_from_slice(&up);
            assert_eq!(all, expected, "{name}: padded + raw bytes do not match");
        }
    }

    #[tokio::test]
    async fn reads_raw_bytes_after_direct_block() {
        let mut padding = VisionPadding::new(USER_ID, [0, 0, 0, 0]);
        let direct = padding
            .pad(BytesMut::from(&b"padded"[..]), VisionCommand::Direct, 0)
            .unwrap();
        let mut stream = VisionStream::new(
            std::io::Cursor::new([direct.to_vec(), b"raw".to_vec()].concat()),
            USER_ID,
            [0, 0, 0, 0],
        );
        let mut output = Vec::new();

        stream.read_to_end(&mut output).await.unwrap();

        assert_eq!(output, b"paddedraw");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_read_waits_for_decoded_bytes_and_never_follows_end() {
        let mut padding = VisionPadding::new(USER_ID, [0, 0, 0, 0]);
        let end = padding
            .pad(BytesMut::from(&b"padded"[..]), VisionCommand::End, 0)
            .unwrap();
        let mut stream =
            VisionStream::new(std::io::Cursor::new(end.to_vec()), USER_ID, [0, 0, 0, 0]);
        let mut output = [0; 3];

        // Still padding: the peer may yet send `Direct`.
        assert!(matches!(stream.raw_read(), RawRead::NotYet));
        stream.read_exact(&mut output).await.unwrap();
        // `End` arrived, but half of its payload is still to be read.
        assert!(matches!(stream.raw_read(), RawRead::NotYet));
        stream.read_exact(&mut output).await.unwrap();
        assert!(matches!(stream.raw_read(), RawRead::Never));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_read_after_direct_is_the_carriers_answer() {
        let mut padding = VisionPadding::new(USER_ID, [0, 0, 0, 0]);
        let direct = padding
            .pad(BytesMut::from(&b"padded"[..]), VisionCommand::Direct, 0)
            .unwrap();
        let mut stream = VisionStream::new(
            std::io::Cursor::new([direct.to_vec(), b"raw".to_vec()].concat()),
            USER_ID,
            [0, 0, 0, 0],
        );
        let mut output = [0; 9];

        stream.read_exact(&mut output[..6]).await.unwrap();
        // "raw" followed the block into the stream's own buffer.
        assert!(matches!(stream.raw_read(), RawRead::NotYet));
        stream.read_exact(&mut output[6..]).await.unwrap();
        assert_eq!(&output, b"paddedraw");
        // A cursor is no socket, and says so as any carrier does by default.
        assert!(matches!(stream.raw_read(), RawRead::Never));
    }
}
