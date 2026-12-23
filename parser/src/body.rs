use crate::parser::BodyEncoding;
use min_http11_core::error::{Error, Result};
use std::num::NonZeroUsize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Maximum size of a request body.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BodySizeLimit {
    /// Counts all the bytes on the wire, including chunk sizes, chunk extensions and trailers.
    WireBytes(u32),
    /// Counts only the decoded bytes. Chunk extensions and trailers then have their own limit, 16 KB
    /// in total.
    BodyBytes(u32),
}

impl From<u32> for BodySizeLimit {
    fn from(value: u32) -> Self {
        Self::WireBytes(value)
    }
}

const MAX_FRAMING_OVERHEAD: u64 = 16_384;
const MAX_RESERVE: u64 = 1_048_576;
const MAX_CHUNK_SIZE_DIGITS: u8 = 16;

/// Part of a body returned by [`BodyDecoder::decode`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BodyPart<'a> {
    Data(&'a [u8]),
    NeedMore,
    End,
}

/// Incremental body decoder.
///
/// It only holds the position in the body, never its bytes, and it never reads past the end of
/// the body. The input can be cut anywhere, even in the middle of a chunk size.
///
/// Use [`decode`](Self::decode) to borrow the data from bytes that are already in memory, and the
/// other methods to get it from a reader. The latter have no timeout. Dropping their future (with
/// [`tokio::time::timeout`] for instance) doesn't lose any data: the decoder can still be used.
pub struct BodyDecoder {
    state: State,
    wire_bytes_left: u64,
    body_bytes_left: u64,
    overhead_bytes_left: u64,
}

#[derive(Copy, Clone)]
enum State {
    /// Bytes left in a body with a Content-Length. Never 0.
    Identity(u64),
    ChunkSize {
        size: u64,
        digits: u8,
    },
    /// Whitespace after the chunk size.
    ChunkSizePadding(u64),
    ChunkExtension(u64),
    /// Line feed at the end of the chunk size line.
    ChunkSizeLf(u64),
    /// Bytes left in the chunk. Never 0.
    ChunkData(u64),
    ChunkDataCr,
    ChunkDataLf,
    Trailer {
        empty: bool,
    },
    TrailerLf {
        empty: bool,
    },
    Done,
}

const CHUNK_START: State = State::ChunkSize { size: 0, digits: 0 };

impl BodyDecoder {
    /// Creates a decoder without a size limit, except for chunk extensions and trailers (16 KB in
    /// total).
    ///
    /// See [`Parser::body_decoder`](crate::parser::Parser::body_decoder) to use the limit of the
    /// parser instead.
    pub fn new(encoding: BodyEncoding) -> Result<Self> {
        let state = match encoding {
            BodyEncoding::Identity { content_length: 0 } => State::Done,
            BodyEncoding::Identity { content_length } => State::Identity(content_length),
            BodyEncoding::Chunked => CHUNK_START,
            BodyEncoding::Unsupported => return Err(Error::UnsupportedTransferEncoding),
        };
        Ok(Self {
            state,
            wire_bytes_left: u64::MAX,
            body_bytes_left: u64::MAX,
            overhead_bytes_left: MAX_FRAMING_OVERHEAD,
        })
    }

    /// Limits the size of what is left of the body.
    ///
    /// Fails right away if the size is already known to be over the limit.
    pub fn with_max_size(mut self, limit: impl Into<BodySizeLimit>) -> Result<Self> {
        (
            self.wire_bytes_left,
            self.body_bytes_left,
            self.overhead_bytes_left,
        ) = match limit.into() {
            BodySizeLimit::WireBytes(limit) => (u64::from(limit), u64::MAX, u64::MAX),
            BodySizeLimit::BodyBytes(limit) => (u64::MAX, u64::from(limit), MAX_FRAMING_OVERHEAD),
        };
        self.check_data_size(self.data_left())?;
        Ok(self)
    }

    /// Whether the end of the body has been reached.
    ///
    /// For a chunked body, the end is after the trailers, so this can still be `false` when all the
    /// data has been returned.
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Returns the next part of the body, with at most `max_bytes` bytes of data, and advances
    /// `input` past what was used.
    ///
    /// The data is borrowed from the input, it is not copied.
    pub fn decode<'a>(
        &mut self,
        input: &mut &'a [u8],
        max_bytes: NonZeroUsize,
    ) -> Result<BodyPart<'a>> {
        self.decode_framing(input)?;
        Ok(if self.is_done() {
            BodyPart::End
        } else if input.is_empty() {
            BodyPart::NeedMore
        } else {
            BodyPart::Data(self.take_data(input, max_bytes))
        })
    }

    /// Appends the next available bytes of the body to `buffer`, at most `max_bytes`.
    /// Returns how many, 0 meaning that the body is over.
    ///
    /// It only waits when nothing is available, so it can return less than `max_bytes` before the
    /// end of the body.
    pub async fn read_part(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
        buffer: &mut Vec<u8>,
        max_bytes: NonZeroUsize,
    ) -> Result<usize> {
        self.read_part_with(reader, max_bytes, |data| buffer.extend_from_slice(data))
            .await
    }

    /// Same as [`read_part`](Self::read_part), but without a copy: the data is borrowed from the
    /// internal buffer of the reader for the duration of the call to `on_data`.
    ///
    /// `on_data` is not called when the body is over.
    pub async fn read_part_with(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
        max_bytes: NonZeroUsize,
        on_data: impl FnOnce(&[u8]),
    ) -> Result<usize> {
        self.read_framing(reader).await?;
        if self.is_done() {
            return Ok(0);
        }
        let mut available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(Error::UnexpectedEndOfFile);
        }
        let data = self.take_data(&mut available, max_bytes);
        let n = data.len();
        on_data(data);
        reader.consume(n);
        Ok(n)
    }

    /// Appends the rest of the body to `buffer`. Returns how many bytes were appended.
    pub async fn read_rest(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
        buffer: &mut Vec<u8>,
    ) -> Result<usize> {
        let start = buffer.len();
        loop {
            self.read_framing(reader).await?;
            if self.is_done() {
                return Ok(buffer.len() - start);
            }
            let left = self.data_left();
            buffer.reserve(left.min(MAX_RESERVE) as usize);
            // With enough capacity, a `BufReader` reads directly into `buffer`,
            // without going through its internal buffer.
            let n = (&mut *reader).take(left).read_buf(buffer).await?;
            if n == 0 {
                return Err(Error::UnexpectedEndOfFile);
            }
            self.advance_data(n as u64);
        }
    }

    /// Reads and drops the rest of the body. Returns how many bytes of data were dropped.
    ///
    /// When the body has not been read to the end, this is required before parsing the next request
    /// of a keep-alive connection. If a lot is left, closing the connection can be cheaper.
    pub async fn skip_rest(&mut self, reader: &mut (impl AsyncBufRead + Unpin)) -> Result<u64> {
        let mut skipped = 0;
        loop {
            match self
                .read_part_with(reader, NonZeroUsize::MAX, |_| ())
                .await?
            {
                0 => return Ok(skipped),
                n => skipped += n as u64,
            }
        }
    }

    /// Reads up to the next byte of data, or to the end of the body.
    async fn read_framing(&mut self, reader: &mut (impl AsyncBufRead + Unpin)) -> Result<()> {
        while !self.is_done() && self.data_left() == 0 {
            // Don't wait for bytes that would be over the limit.
            self.check_wire()?;
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Err(Error::UnexpectedEndOfFile);
            }
            let mut input = available;
            let result = self.decode_framing(&mut input);
            let used = available.len() - input.len();
            reader.consume(used);
            result?;
        }
        Ok(())
    }

    /// Advances `input` to the next byte of data, to the end of the body, or to the end of `input`.
    ///
    /// On error, the invalid byte is not used and the state is not changed, so that using the
    /// decoder again gives the same error.
    fn decode_framing(&mut self, input: &mut &[u8]) -> Result<()> {
        while !self.is_done() && self.data_left() == 0 {
            self.check_wire()?;
            let Some((&byte, rest)) = input.split_first() else {
                return Ok(());
            };
            let overhead = u64::from(matches!(
                self.state,
                State::ChunkSizePadding(_) | State::ChunkExtension(_) | State::Trailer { .. }
            ));
            if overhead > self.overhead_bytes_left {
                return Err(Error::RequestTooLarge);
            }
            let state = self.state.next(byte)?;
            if let State::ChunkData(size) = state {
                // `wire_left` still includes the line feed.
                if size > self.body_bytes_left || size >= self.wire_bytes_left {
                    return Err(Error::RequestTooLarge);
                }
            }
            self.state = state;
            self.wire_bytes_left -= 1;
            self.overhead_bytes_left -= overhead;
            *input = rest;
        }
        Ok(())
    }

    /// Takes at most `max_bytes` bytes of data from `input`.
    fn take_data<'a>(&mut self, input: &mut &'a [u8], max_bytes: NonZeroUsize) -> &'a [u8] {
        let n = self
            .data_left()
            .min(input.len().min(max_bytes.get()) as u64);
        let (data, rest) = input.split_at(n as usize);
        *input = rest;
        self.advance_data(n);
        data
    }

    /// Contiguous bytes of data left, 0 if what comes next is not data.
    fn data_left(&self) -> u64 {
        match self.state {
            State::Identity(left) | State::ChunkData(left) => left,
            _ => 0,
        }
    }

    fn advance_data(&mut self, n: u64) {
        match &mut self.state {
            State::Identity(left) => {
                *left -= n;
                if *left == 0 {
                    self.state = State::Done;
                }
            }
            State::ChunkData(left) => {
                *left -= n;
                if *left == 0 {
                    self.state = State::ChunkDataCr;
                }
            }
            _ => return,
        }
        self.wire_bytes_left -= n;
        self.body_bytes_left -= n;
    }

    fn check_wire(&self) -> Result<()> {
        if self.wire_bytes_left == 0 {
            Err(Error::RequestTooLarge)
        } else {
            Ok(())
        }
    }

    fn check_data_size(&self, size: u64) -> Result<()> {
        if size > self.wire_bytes_left || size > self.body_bytes_left {
            Err(Error::RequestTooLarge)
        } else {
            Ok(())
        }
    }
}

impl State {
    /// Returns the state after a byte that is not data.
    fn next(self, byte: u8) -> Result<Self> {
        Ok(match (self, byte) {
            (State::ChunkSize { size, digits }, _) if byte.is_ascii_hexdigit() => {
                if digits == MAX_CHUNK_SIZE_DIGITS {
                    return Err(Error::BadRequest);
                }
                let digit = (byte as char).to_digit(16).unwrap_or_default();
                State::ChunkSize {
                    size: size << 4 | u64::from(digit),
                    digits: digits + 1,
                }
            }
            (State::ChunkSize { digits: 0, .. }, _) => return Err(Error::BadRequest),
            (State::ChunkSize { size, .. } | State::ChunkSizePadding(size), b' ' | b'\t') => {
                State::ChunkSizePadding(size)
            }
            (State::ChunkSize { size, .. } | State::ChunkSizePadding(size), b';') => {
                State::ChunkExtension(size)
            }
            (
                State::ChunkSize { size, .. }
                | State::ChunkSizePadding(size)
                | State::ChunkExtension(size),
                b'\r',
            ) => State::ChunkSizeLf(size),
            // A line feed alone is not a line end. Accepting it (or ignoring it) can lead to
            // request smuggling when a proxy doesn't do the same.
            (State::ChunkExtension(size), _) if byte != b'\n' => State::ChunkExtension(size),
            (State::ChunkSizeLf(0), b'\n') => State::Trailer { empty: true },
            (State::ChunkSizeLf(size), b'\n') => State::ChunkData(size),
            (State::ChunkDataCr, b'\r') => State::ChunkDataLf,
            (State::ChunkDataLf, b'\n') => CHUNK_START,
            (State::Trailer { empty }, b'\r') => State::TrailerLf { empty },
            (State::Trailer { .. }, _) if byte != b'\n' => State::Trailer { empty: false },
            (State::TrailerLf { empty: true }, b'\n') => State::Done,
            (State::TrailerLf { empty: false }, b'\n') => State::Trailer { empty: true },
            _ => return Err(Error::BadRequest),
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::method::Method;
    use crate::parser::Parser;
    use std::time::Duration;
    use tokio::io::{AsyncWriteExt, BufReader, duplex};

    const IDENTITY: BodyEncoding = BodyEncoding::Identity { content_length: 18 };
    const CHUNKED: &[u8] = b"10;a=b\r\nhello rusty worl\r\n2 \r\nd!\r\n0\r\nX-T: 1\r\n\r\n";
    const DATA: &[u8] = b"hello rusty world!";
    const NEXT: &[u8] = b"GET /next HTTP/1.1\r\n";

    /// Encoded bodies for `DATA`.
    fn bodies() -> [(BodyEncoding, &'static [u8]); 2] {
        [(IDENTITY, DATA), (BodyEncoding::Chunked, CHUNKED)]
    }

    fn max_bytes(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    fn decode_all(mut decoder: BodyDecoder, mut input: &[u8]) -> Result<Vec<u8>> {
        let mut data = vec![];
        loop {
            match decoder.decode(&mut input, NonZeroUsize::MAX)? {
                BodyPart::Data(part) => data.extend_from_slice(part),
                BodyPart::NeedMore => return Err(Error::UnexpectedEndOfFile),
                BodyPart::End => return Ok(data),
            }
        }
    }

    fn chunked(limit: impl Into<BodySizeLimit>) -> BodyDecoder {
        BodyDecoder::new(BodyEncoding::Chunked)
            .unwrap()
            .with_max_size(limit)
            .unwrap()
    }

    /// Runs the decoder both from memory and from a reader and checks that the results match.
    async fn error(encoding: BodyEncoding, bytes: &[u8]) -> Error {
        let error = decode_all(BodyDecoder::new(encoding).unwrap(), bytes).unwrap_err();
        for capacity in [1, 1024] {
            let mut decoder = BodyDecoder::new(encoding).unwrap();
            let mut reader = BufReader::with_capacity(capacity, bytes);
            assert_eq!(
                decoder.read_rest(&mut reader, &mut vec![]).await,
                Err(decode_all(BodyDecoder::new(encoding).unwrap(), bytes).unwrap_err())
            );
            // The error is permanent.
            assert_eq!(
                decoder.skip_rest(&mut reader).await,
                Err(decode_all(BodyDecoder::new(encoding).unwrap(), bytes).unwrap_err())
            );
        }
        error
    }

    #[test]
    fn decode_with_any_split_and_max_bytes() {
        for (encoding, body) in bodies() {
            let bytes = [body, NEXT].concat();
            for split in 1..=bytes.len() {
                for max_bytes in [1, 3, 7, usize::MAX].map(max_bytes) {
                    let mut decoder = BodyDecoder::new(encoding).unwrap();
                    let mut data = vec![];
                    let mut used = 0;
                    'pieces: for piece in bytes.chunks(split) {
                        let mut input = piece;
                        loop {
                            let part = decoder.decode(&mut input, max_bytes).unwrap();
                            match part {
                                BodyPart::Data(part) => {
                                    assert!(!part.is_empty() && part.len() <= max_bytes.get());
                                    data.extend_from_slice(part);
                                }
                                BodyPart::NeedMore => {
                                    assert!(input.is_empty());
                                    used += piece.len();
                                    break;
                                }
                                BodyPart::End => {
                                    used += piece.len() - input.len();
                                    break 'pieces;
                                }
                            }
                        }
                    }
                    assert!(decoder.is_done());
                    assert_eq!(data, DATA);
                    assert_eq!(&bytes[used..], NEXT);
                }
            }
        }
    }

    #[test]
    fn decode_borrows_from_the_input() {
        let bytes = CHUNKED.to_vec();
        let parts: Vec<&[u8]> = {
            // The parts outlive both the decoder and the cursor on the input.
            let mut decoder = BodyDecoder::new(BodyEncoding::Chunked).unwrap();
            let mut input = bytes.as_slice();
            std::iter::from_fn(
                || match decoder.decode(&mut input, max_bytes(10)).unwrap() {
                    BodyPart::Data(data) => Some(data),
                    _ => None,
                },
            )
            .collect()
        };
        assert_eq!(parts, [&b"hello rust"[..], b"y worl", b"d!"]);
        assert!(bytes.as_ptr_range().contains(&parts[0].as_ptr()));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn read_part_then_decide() {
        for (encoding, body) in bodies() {
            let bytes = [body, NEXT].concat();
            for capacity in [1, 2, 5, 1024] {
                // Stop after the first bytes, and skip the rest.
                let mut reader = BufReader::with_capacity(capacity, bytes.as_slice());
                let mut decoder = BodyDecoder::new(encoding).unwrap();
                let mut buffer = b"before".to_vec();
                while let Some(max_bytes) = NonZeroUsize::new(11 - buffer.len()) {
                    let n = decoder.read_part(&mut reader, &mut buffer, max_bytes);
                    assert!((1..=max_bytes.get()).contains(&n.await.unwrap()));
                }
                assert_eq!(buffer, b"beforehello");
                assert_eq!(decoder.skip_rest(&mut reader).await, Ok(13));
                assert!(decoder.is_done());
                assert_eq!(
                    decoder
                        .read_part(&mut reader, &mut buffer, max_bytes(1))
                        .await,
                    Ok(0)
                );
                buffer.clear();
                let (method, path) = Parser::default()
                    .parse_request_line(&mut reader, &mut buffer)
                    .await
                    .unwrap();
                assert_eq!((method, path), (Method::Get, &b"/next"[..]));

                // Read the first bytes without a copy, then the rest.
                let mut reader = BufReader::with_capacity(capacity, bytes.as_slice());
                let mut decoder = BodyDecoder::new(encoding).unwrap();
                let mut first = 0;
                let n = decoder
                    .read_part_with(&mut reader, max_bytes(1), |data| first = data[0])
                    .await;
                assert_eq!((n, first), (Ok(1), b'h'));
                let mut buffer = vec![];
                assert_eq!(decoder.read_rest(&mut reader, &mut buffer).await, Ok(17));
                assert_eq!(buffer, &DATA[1..]);
                buffer.clear();
                reader.read_to_end(&mut buffer).await.unwrap();
                assert_eq!(buffer, NEXT);
            }
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn resume_after_timeout() {
        for (encoding, body) in bodies() {
            for split in 0..body.len() {
                let (mut client, server) = duplex(1024);
                let mut reader = BufReader::new(server);
                let mut decoder = BodyDecoder::new(encoding).unwrap();
                let mut buffer = vec![];
                client.write_all(&body[..split]).await.unwrap();
                // Read what was sent, until the client stalls.
                tokio::time::timeout(Duration::from_secs(1), async {
                    decoder.read_rest(&mut reader, &mut buffer).await
                })
                .await
                .unwrap_err();
                client.write_all(&body[split..]).await.unwrap();
                decoder.read_rest(&mut reader, &mut buffer).await.unwrap();
                assert_eq!(buffer, DATA);
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invalid_bodies() {
        for (encoding, body) in bodies() {
            for len in 0..body.len() {
                assert_eq!(
                    error(encoding, &body[..len]).await,
                    Error::UnexpectedEndOfFile
                );
            }
        }
        for bytes in [
            &b"\r\n"[..],
            b"x\r\n",
            b"+5\r\nhello\r\n",
            b"5 5\r\nhello\r\n",
            b"00000000000000005\r\nhello\r\n",
            b"5\nhello\r\n",
            b"5;a\nhello\r\n",
            b"5;a\rb\r\nhello\r\n",
            b"5\r\nhello!\r\n",
            b"5\r\nhello\n",
            b"0\r\n\n",
            b"0\r\nX-T: 1\n\r\n",
        ] {
            assert_eq!(
                error(BodyEncoding::Chunked, bytes).await,
                Error::BadRequest,
                "{}",
                bytes.escape_ascii()
            );
        }
        assert!(matches!(
            BodyDecoder::new(BodyEncoding::Unsupported),
            Err(Error::UnsupportedTransferEncoding)
        ));
    }

    #[test]
    fn size_limits() {
        for limit in [BodySizeLimit::WireBytes(18), BodySizeLimit::BodyBytes(18)] {
            let decoder = BodyDecoder::new(IDENTITY).unwrap();
            assert_eq!(
                decode_all(decoder.with_max_size(limit).unwrap(), DATA).unwrap(),
                DATA
            );
        }
        for limit in [BodySizeLimit::WireBytes(17), BodySizeLimit::BodyBytes(17)] {
            let decoder = BodyDecoder::new(IDENTITY).unwrap();
            assert!(matches!(
                decoder.with_max_size(limit),
                Err(Error::RequestTooLarge)
            ));
        }
        let decoder = chunked(CHUNKED.len() as u32);
        assert_eq!(decode_all(decoder, CHUNKED).unwrap(), DATA);
        for limit in 0..CHUNKED.len() as u32 {
            let decoder = chunked(limit);
            assert_eq!(decode_all(decoder, CHUNKED), Err(Error::RequestTooLarge));
        }
        let decoder = chunked(BodySizeLimit::BodyBytes(18));
        assert_eq!(decode_all(decoder, CHUNKED).unwrap(), DATA);
        for limit in 0..18 {
            let decoder = chunked(BodySizeLimit::BodyBytes(limit));
            assert_eq!(decode_all(decoder, CHUNKED), Err(Error::RequestTooLarge));
        }
        // Fails as soon as the chunk size is known.
        for limit in [BodySizeLimit::WireBytes(100), BodySizeLimit::BodyBytes(100)] {
            for bytes in [&b"65\r\n"[..], b"ffffffffffffffff\r\n"] {
                assert_eq!(
                    decode_all(chunked(limit), bytes),
                    Err(Error::RequestTooLarge)
                );
            }
        }
    }

    #[test]
    fn framing_overhead_limit() {
        let padding = "a".repeat(MAX_FRAMING_OVERHEAD as usize);
        for body in [
            format!("1;{padding}\r\n1\r\n0\r\n\r\n"),
            format!("1{}\r\n1\r\n0\r\n\r\n", padding.replace('a', " ")),
            format!("1\r\n1\r\n0\r\n{padding}\r\n\r\n"),
            // The limit is on the total.
            format!("{}0\r\n\r\n", "1;aaa\r\n1\r\n".repeat(padding.len() / 4)),
        ] {
            let body = body.as_bytes();
            assert_eq!(
                decode_all(BodyDecoder::new(BodyEncoding::Chunked).unwrap(), body),
                Err(Error::RequestTooLarge)
            );
            assert_eq!(
                decode_all(chunked(BodySizeLimit::BodyBytes(65_536)), body),
                Err(Error::RequestTooLarge)
            );
            assert!(decode_all(chunked(body.len() as u32), body).is_ok());
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn does_not_wait_past_the_limit() {
        // The client is still connected, but the limit is reached.
        let (mut client, server) = duplex(1024);
        client.write_all(b"1\r\n1\r\n").await.unwrap();
        let mut reader = BufReader::new(server);
        let parser = Parser::default().with_body_max_size(6);
        assert_eq!(
            parser
                .parse_body(&mut reader, &mut vec![], BodyEncoding::Chunked)
                .await,
            Err(Error::RequestTooLarge)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn parser_limit() {
        let mut buffer = b"before".to_vec();
        for limit in [BodySizeLimit::WireBytes(49), BodySizeLimit::BodyBytes(18)] {
            let parser = Parser::default().with_body_max_size(limit);
            for (encoding, body) in bodies() {
                assert_eq!(
                    parser.parse_body(&mut &*body, &mut buffer, encoding).await,
                    Ok(DATA)
                );
                assert_eq!(buffer, DATA);
            }
        }
        let parser = Parser::default().with_body_max_size(17);
        assert!(matches!(
            parser.body_decoder(IDENTITY),
            Err(Error::RequestTooLarge)
        ));
        // A large limit must not make a large announced size allocate or panic.
        let parser = Parser::default().with_body_max_size(u32::MAX);
        let encoding = BodyEncoding::Identity {
            content_length: u64::from(u32::MAX),
        };
        let mut buffer = vec![];
        assert_eq!(
            parser
                .parse_body(&mut &b"1"[..], &mut buffer, encoding)
                .await,
            Err(Error::UnexpectedEndOfFile)
        );
        assert!(buffer.capacity() < 4 * MAX_RESERVE as usize);
    }
}
