use crate::body::{BodyDecoder, BodySizeLimit};
use memchr::{memchr, memchr_iter};
use min_http11_core::error::{Error, Result};
use min_http11_core::method::Method;
use min_http11_core::request::*;
use min_http11_core::version::Version;
use read_until_slice::AsyncBufReadUntilSliceExt;
use std::collections::BTreeMap;
use std::str::from_utf8;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};
use tokio::time::timeout;
use tracing::debug;

pub struct Request<'a> {
    pub method: Method,
    pub path: &'a [u8],
    pub known_headers: KnownHeaders<'a>,
    pub custom_headers: Option<BTreeMap<&'static [u8], &'a [u8]>>,
    pub body: Option<&'a [u8]>,
}

pub struct Parser {
    idle_timeout: Duration,
    request_line_read_timeout: Duration,
    headers_read_timeout: Duration,
    body_read_timeout: Duration,
    request_line_max_size: u64,
    headers_max_size: u64,
    body_max_size: BodySizeLimit,
    other_headers: Vec<&'static [u8]>,
}

// 16 KB for the url and 128 KB for the headers, with some margin for the rest of the request line and
// for the headers added by a proxy.
const DEFAULT_REQUEST_LINE_MAX_SIZE: u32 = 16_384 + 256;
const DEFAULT_HEADERS_MAX_SIZE: u32 = 131_072 + 4_096;

// Cloudflare reuses connections for up to 900 seconds after the last request. This has to be longer,
// so that it doesn't send a request on a connection that is being closed.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(920);

impl Default for Parser {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            request_line_read_timeout: Duration::from_millis(1_000_u64),
            headers_read_timeout: Duration::from_millis(1_000_u64),
            body_read_timeout: Duration::from_millis(10_000_u64),
            request_line_max_size: DEFAULT_REQUEST_LINE_MAX_SIZE as u64,
            headers_max_size: DEFAULT_HEADERS_MAX_SIZE as u64,
            body_max_size: BodySizeLimit::WireBytes(65_536),
            other_headers: vec![],
        }
    }
}

impl Parser {
    /// Adds a header to the custom headers returned by the parser.
    ///
    /// The header is matched ignoring the case, and returned with its lowercase name.
    /// If it's one of the [`KnownHeaders`], then it is returned in both.
    pub fn with_header(mut self, header_name: &'static [u8]) -> Result<Self> {
        let header_name: &'static [u8] = (&HeaderName::try_from_static(header_name)?).try_into()?;
        if !self.other_headers.contains(&header_name) {
            self.other_headers.push(header_name);
        }
        Ok(self)
    }
    /// Maximum time that a keep-alive connection can stay idle between two requests, 920 seconds
    /// by default.
    ///
    /// Behind a proxy, this should be longer than the time that the proxy keeps idle connections
    /// (900 seconds for Cloudflare).
    ///
    /// Only [`wait_for_next_request`](Self::wait_for_next_request) uses it.
    pub fn with_idle_timeout(self, timeout: Duration) -> Self {
        Parser {
            idle_timeout: timeout,
            ..self
        }
    }
    pub fn with_request_line_read_timeout(self, timeout: Duration) -> Self {
        Parser {
            request_line_read_timeout: timeout,
            ..self
        }
    }
    pub fn with_headers_read_timeout(self, timeout: Duration) -> Self {
        Parser {
            headers_read_timeout: timeout,
            ..self
        }
    }
    pub fn with_body_read_timeout(self, timeout: Duration) -> Self {
        Parser {
            body_read_timeout: timeout,
            ..self
        }
    }
    /// Maximum size of the request line, including the line end.
    ///
    /// The default is enough for a 16 KB url.
    pub fn with_request_line_max_size(self, size: u32) -> Self {
        Parser {
            request_line_max_size: size as u64,
            ..self
        }
    }
    /// Maximum total size of the headers, including the empty line at the end.
    ///
    /// The default is a bit more than 128 KB.
    pub fn with_headers_max_size(self, size: u32) -> Self {
        Parser {
            headers_max_size: size as u64,
            ..self
        }
    }
    /// A `u32` limits the number of bytes on the wire ([`BodySizeLimit::WireBytes`]).
    pub fn with_body_max_size(self, size: impl Into<BodySizeLimit>) -> Self {
        Parser {
            body_max_size: size.into(),
            ..self
        }
    }
}

const SPACE: u8 = b' ';
const COLON: u8 = b':';
const DEL: u8 = 0x7F;
const CR: u8 = b'\r';
const LF: u8 = b'\n';
const CRLF: &[u8] = b"\r\n";

#[derive(Copy, Clone, Debug)]
pub enum BodyEncoding {
    Identity { content_length: u64 },
    Chunked,
    Unsupported,
}

impl Parser {
    /// Reads only the request line, so that the request can be handled (or rejected) without parsing
    /// the headers.
    ///
    /// The previous content of `buffer` is cleared.
    pub async fn parse_request_line<'a, 'b, 'c: 'a>(
        &'a self,
        reader: &'b mut (impl AsyncBufRead + Unpin),
        buffer: &'c mut Vec<u8>,
    ) -> Result<(Method, &'c [u8])> {
        buffer.clear();
        timeout(self.request_line_read_timeout, async {
            let mut reader = reader.take(self.request_line_max_size);
            let n = reader.read_until_slice(CRLF, buffer).await.map_err(|err| {
                if reader.limit() == 0 {
                    Error::RequestTooLarge
                } else {
                    err.into()
                }
            })?;
            if n < 2 {
                return Err(if reader.limit() == 0 {
                    Error::RequestTooLarge
                } else {
                    Error::UnexpectedEndOfFile
                });
            }
            if n == 2 {
                // Allow 1 leading empty line
                // [RFC 9112](https://datatracker.ietf.org/doc/html/rfc9112#section-2.2)
                if !buffer.ends_with(CRLF) {
                    return Err(if reader.limit() == 0 {
                        Error::RequestTooLarge
                    } else {
                        Error::UnexpectedEndOfFile
                    });
                }
                buffer.clear();
                let n = reader.read_until_slice(CRLF, buffer).await.map_err(|err| {
                    if reader.limit() == 0 {
                        Error::RequestTooLarge
                    } else {
                        err.into()
                    }
                })?;
                if n < 2 {
                    return Err(if reader.limit() == 0 {
                        Error::RequestTooLarge
                    } else {
                        Error::UnexpectedEndOfFile
                    });
                }
            }
            let request_line = buffer.strip_suffix(CRLF).ok_or_else(|| {
                if reader.limit() == 0 {
                    Error::RequestTooLarge
                } else {
                    Error::UnexpectedEndOfFile
                }
            })?;
            split_request_line(request_line)
        })
        .await
        .map_err(|_| Error::ReadTimeout)?
    }

    /// Reads the headers, after [`parse_request_line`](Self::parse_request_line).
    ///
    /// The previous content of `buffer` is cleared.
    pub async fn parse_headers<'a, 'b, 'c: 'a>(
        &'a self,
        reader: &'b mut (impl AsyncBufRead + Unpin),
        buffer: &'c mut Vec<u8>,
    ) -> Result<(KnownHeaders<'a>, Option<BTreeMap<&'static [u8], &'a [u8]>>)> {
        buffer.clear();
        timeout(self.headers_read_timeout, async {
            let mut reader = reader.take(self.headers_max_size);
            loop {
                let n = reader.read_until_slice(CRLF, buffer).await.map_err(|err| {
                    if reader.limit() == 0 {
                        Error::RequestTooLarge
                    } else {
                        err.into()
                    }
                })?;
                if n == 0 {
                    return Err(if reader.limit() == 0 {
                        Error::RequestTooLarge
                    } else {
                        Error::UnexpectedEndOfFile
                    });
                }
                if !buffer.ends_with(CRLF) {
                    return Err(if reader.limit() == 0 {
                        Error::RequestTooLarge
                    } else {
                        Error::UnexpectedEndOfFile
                    });
                }
                if n == 2 {
                    break;
                }
            }
            self.split_headers(&buffer[..buffer.len() - 2])
        })
        .await
        .map_err(|_| Error::ReadTimeout)?
    }

    /// Waits for the next request of a keep-alive connection, for at most the idle timeout.
    ///
    /// Call this after sending a response, and before parsing the next request. Without it, the time
    /// spent waiting counts towards the read timeout of the request line, which is what is wanted for
    /// the first request of a connection.
    ///
    /// Nothing is consumed. If the client closes the connection instead of sending another request,
    /// then the error is [`Error::UnexpectedEndOfFile`].
    pub async fn wait_for_next_request(
        &self,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> Result<()> {
        let available = timeout(self.idle_timeout, reader.fill_buf())
            .await
            .map_err(|_| Error::ReadTimeout)??;
        if available.is_empty() {
            return Err(Error::UnexpectedEndOfFile);
        }
        Ok(())
    }

    /// Parses header lines, without the empty line at the end.
    #[allow(clippy::type_complexity)]
    fn split_headers<'a>(
        &self,
        mut lines: &'a [u8],
    ) -> Result<(KnownHeaders<'a>, Option<BTreeMap<&'static [u8], &'a [u8]>>)> {
        let mut known_headers = KnownHeaders::default();
        let mut custom_headers = None;
        while !lines.is_empty() {
            // If this line has no colon, then the name includes the line end, which is invalid.
            let colon = memchr(COLON, lines).ok_or(Error::BadRequest)?;
            let (name, rest) = lines.split_at(colon);
            if name.is_empty() || name.iter().any(|&b| b <= SPACE || b >= DEL) {
                return Err(Error::BadRequest);
            }
            let end = find_line_end(rest).ok_or(Error::BadRequest)?;
            let value = rest[1..end].trim_ascii();
            lines = &rest[end + 2..];
            debug!("{}: {}", name.escape_ascii(), value.escape_ascii());
            set_known_header(&mut known_headers, name, value)?;
            if let Some(&name) = self
                .other_headers
                .iter()
                .find(|it| it.eq_ignore_ascii_case(name))
            {
                custom_headers
                    .get_or_insert_with(BTreeMap::new)
                    .insert(name, value);
            }
        }
        Ok((known_headers, custom_headers))
    }

    pub fn body_encoding(&self, headers: &KnownHeaders) -> Result<BodyEncoding> {
        match headers.transfer_encoding.map(|it| it.trim_ascii()) {
            Some(value) if value.eq_ignore_ascii_case(b"chunked") => {
                return Ok(BodyEncoding::Chunked);
            }
            Some(value) if value.eq_ignore_ascii_case(b"identity") => {}
            Some(_) => return Ok(BodyEncoding::Unsupported),
            None => {}
        }
        match headers.content_length {
            Some(content_length) => {
                if let Some(content_length) = from_utf8(content_length)
                    .ok()
                    .and_then(|it| it.parse::<u64>().ok())
                {
                    Ok(BodyEncoding::Identity { content_length })
                } else {
                    Err(Error::BadRequest)
                }
            }
            None => Ok(BodyEncoding::Identity { content_length: 0 }),
        }
    }

    /// Reads the whole body.
    ///
    /// The previous content of `buffer` is cleared.
    pub async fn parse_body<'a, 'b, 'c: 'a>(
        &'a self,
        reader: &'b mut (impl AsyncBufRead + Unpin),
        buffer: &'c mut Vec<u8>,
        body_encoding: BodyEncoding,
    ) -> Result<&'c [u8]> {
        buffer.clear();
        timeout(self.body_read_timeout, async {
            self.body_decoder(body_encoding)?
                .read_rest(reader, buffer)
                .await
        })
        .await
        .map_err(|_| Error::ReadTimeout)??;
        Ok(buffer)
    }

    /// Returns a decoder to read the body in steps, with the maximum body size of this parser.
    ///
    /// The body read timeout of the parser doesn't apply to it.
    pub fn body_decoder(&self, body_encoding: BodyEncoding) -> Result<BodyDecoder> {
        BodyDecoder::new(body_encoding)?.with_max_size(self.body_max_size)
    }
}

/// Parses a request line, without the line end.
fn split_request_line(request_line: &[u8]) -> Result<(Method, &[u8])> {
    debug!("{}", request_line.escape_ascii());
    let mut iter = memchr_iter(SPACE, request_line);
    let first = iter.next().ok_or(Error::BadRequest)?;
    let second = iter.next().ok_or(Error::BadRequest)?;
    if iter.next().is_some() {
        return Err(Error::BadRequest);
    }
    let method = Method::try_from(&request_line[0..first])?;
    let path = &request_line[first + 1..second];
    let _ = Version::try_from(&request_line[second + 1..])?;
    Ok((method, path))
}

/// Returns the position of the first CRLF.
fn find_line_end(bytes: &[u8]) -> Option<usize> {
    memchr_iter(CR, bytes).find(|&i| bytes.get(i + 1) == Some(&LF))
}

/// Sets the field for the header, if it's a known one.
///
/// When a header is repeated, the last value is kept, except for the ones that are used to find out
/// which site the request is for and where it ends: repeating those is an error.
fn set_known_header<'a>(
    known_headers: &mut KnownHeaders<'a>,
    name: &[u8],
    value: &'a [u8],
) -> Result<()> {
    macro_rules! set {
        ($($header:ident => $field:ident),*) => {
            $(if name.eq_ignore_ascii_case($header) {
                known_headers.$field = Some(value);
            } else)* {}
        };
    }
    macro_rules! set_once {
        ($header:ident => $field:ident $(, excludes $other:ident)?) => {
            if name.eq_ignore_ascii_case($header) {
                if known_headers.$field.is_some() $(|| known_headers.$other.is_some())? {
                    return Err(Error::BadRequest);
                }
                known_headers.$field = Some(value);
                return Ok(());
            }
        };
    }
    // The length is enough to rule out most of the names without comparing them.
    match name.len() {
        4 => set_once!(HOST => host),
        14 => set_once!(CONTENT_LENGTH => content_length, excludes transfer_encoding),
        17 => set_once!(TRANSFER_ENCODING => transfer_encoding, excludes content_length),
        _ => {}
    }
    #[cfg(feature = "_minimal")]
    match name.len() {
        8 => set!(IF_MATCH => if_match),
        13 => set!(IF_NONE_MATCH => if_none_match),
        19 => set!(X_HUB_SIGNATURE_256 => x_hub_signature_256_hash),
        _ => {}
    }
    #[cfg(not(feature = "_minimal"))]
    match name.len() {
        5 => set!(RANGE => range),
        6 => set!(
            ACCEPT => accept,
            COOKIE => cookie,
            EXPECT => expect,
            ORIGIN => origin
        ),
        7 => set!(REFERER => referer),
        8 => set!(IF_MATCH => if_match, IF_RANGE => if_range),
        9 => set!(SEC_CH_UA => sec_ch_ua, X_REAL_IP => x_real_ip),
        10 => set!(
            CONNECTION => connection,
            USER_AGENT => user_agent
        ),
        12 => set!(
            CONTENT_TYPE => content_type,
            X_CSRF_TOKEN => x_csrf_token
        ),
        13 => set!(AUTHORIZATION => authorization, IF_NONE_MATCH => if_none_match),
        14 => set!(
            SEC_FETCH_DEST => sec_fetch_dest,
            SEC_FETCH_MODE => sec_fetch_mode,
            SEC_FETCH_SITE => sec_fetch_site,
            SEC_FETCH_USER => sec_fetch_user
        ),
        15 => set!(
            ACCEPT_ENCODING => accept_encoding,
            ACCEPT_LANGUAGE => accept_language,
            X_FORWARDED_FOR => x_forwarded_for
        ),
        16 => set!(
            CONTENT_ENCODING => content_encoding,
            SEC_CH_UA_MOBILE => sec_ch_ua_mobile,
            X_FORWARDED_HOST => x_forwarded_host
        ),
        17 => set!(
            IF_MODIFIED_SINCE => if_modified_since,
            X_FORWARDED_PROTO => x_forwarded_proto
        ),
        18 => set!(SEC_CH_UA_PLATFORM => sec_ch_ua_platform),
        19 => set!(
            IF_UNMODIFIED_SINCE => if_unmodified_since,
            X_HUB_SIGNATURE_256 => x_hub_signature_256_hash
        ),
        29 => set!(ACCESS_CONTROL_REQUEST_METHOD => access_control_request_method),
        30 => set!(ACCESS_CONTROL_REQUEST_HEADERS => access_control_request_headers),
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use std::io::Cursor;
    use tokio::io::{AsyncWriteExt, BufReader, duplex};

    #[tokio::test(flavor = "current_thread")]
    async fn parse_request_line_and_headers() {
        let parser = Parser::default();
        let bytes = b"\
            GET /test HTTP/1.1\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Get);
        assert_eq!(&path, b"/test");
        let bytes = b"\
            HEAD / HTTP/1.1\r\n\
            Host: example.org\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Head);
        assert_eq!(&path, b"/");
        let (known_headers, _) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.host, Some(b"example.org".as_slice()));
        let bytes = b"\
            POST /post HTTP/1.1\r\n\
            Host: example.org\r\n\
            content-type: application/json\r\n\
            content-length: 0\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Post);
        assert_eq!(&path, b"/post");
        let (known_headers, _) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.host, Some(b"example.org".as_slice()));
        #[cfg(not(feature = "_minimal"))]
        assert_eq!(
            known_headers.content_type,
            Some(b"application/json".as_slice())
        );
        assert_eq!(known_headers.content_length, Some(b"0".as_slice()));
        let bytes = b"\
            GET /test HTTP/1.1\r\n\
            Host: example.org\r\n\
            Host: fake.xyz\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Get);
        assert_eq!(&path, b"/test");
        assert!(
            parser
                .parse_headers(&mut reader, &mut buffer)
                .await
                .is_err()
        );
        let bytes = b"\
            GET /test HTTP/1.1\r\n\
            Content-Length: 100\r\n\
            Transfer-Encoding: chunked\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Get);
        assert_eq!(&path, b"/test");
        assert!(
            parser
                .parse_headers(&mut reader, &mut buffer)
                .await
                .is_err()
        );
        let bytes = b"\
            GET /test HTTP/1.1\r\n\
            Host: example.org\r\n\
            x-test: 1\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let parser = parser.with_header(b"x-test").unwrap();
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Get);
        assert_eq!(&path, b"/test");
        let (known_headers, custom_headers) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.host, Some(b"example.org".as_slice()));
        assert!(custom_headers.is_some());
        let custom_headers = custom_headers.unwrap();
        assert_eq!(
            custom_headers.get(b"x-test".as_slice()),
            Some(&b"1".as_slice())
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn parse_request_with_body() {
        let parser = Parser::default();
        let bytes = b"\
            POST /post HTTP/1.1\r\n\
            Host: example.org\r\n\
            content-type: application/json\r\n\
            content-length: 0\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Post);
        assert_eq!(&path, b"/post");
        let (known_headers, _) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.host, Some(b"example.org".as_slice()));
        #[cfg(not(feature = "_minimal"))]
        assert_eq!(
            known_headers.content_type,
            Some(b"application/json".as_slice())
        );
        assert_eq!(known_headers.content_length, Some(b"0".as_slice()));
        let body_encoding = parser.body_encoding(&known_headers).unwrap();
        assert!(
            matches!(body_encoding, BodyEncoding::Identity { content_length } if content_length == 0)
        );
        let body = parser
            .parse_body(&mut reader, &mut buffer, body_encoding)
            .await
            .unwrap();
        assert_eq!(body, b"");

        let bytes = b"\
            POST /test HTTP/1.1\r\n\
            Host: example.org\r\n\
            Content-Length: 11\r\n\
            \r\n\
            hello world\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Post);
        assert_eq!(&path, b"/test");
        let (known_headers, _) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.content_length, Some(b"11".as_slice()));
        let body_encoding = parser.body_encoding(&known_headers).unwrap();
        assert!(
            matches!(body_encoding, BodyEncoding::Identity { content_length } if content_length == 11)
        );
        let body = parser
            .parse_body(&mut reader, &mut buffer, body_encoding)
            .await
            .unwrap();
        assert_eq!(body, b"hello world");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn parse_request_with_chunked_body() {
        let parser = Parser::default();
        let bytes = b"\
            POST /test HTTP/1.1\r\n\
            Host: example.org\r\n\
            Transfer-Encoding: chunked\r\n\
            \r\n\
            10\r\n\
            hello rusty worl\r\n\
            2\r\n\
            d!\r\n\
            0\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Post);
        assert_eq!(&path, b"/test");
        let (known_headers, _) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.transfer_encoding, Some(b"chunked".as_slice()));
        let body_encoding = parser.body_encoding(&known_headers).unwrap();
        assert!(matches!(body_encoding, BodyEncoding::Chunked));
        let body = parser
            .parse_body(&mut reader, &mut buffer, body_encoding)
            .await
            .unwrap();
        assert_eq!(body, b"hello rusty world!");

        let bytes = b"\
            POST /test HTTP/1.1\r\n\
            Host: example.org\r\n\
            Transfer-Encoding: chunked\r\n\
            \r\n\
            d\r\n\
            chunked with \r\n\
            8\r\n\
            trailers\r\n\
            0\r\n\
            X-Trailer-One: t1\r\n\
            X-Trailer-Two: t2\r\n\
            \r\n\
        ";
        let cursor = Cursor::new(bytes);
        let mut reader = BufReader::new(cursor);
        let mut buffer = vec![];
        let (method, path) = parser
            .parse_request_line(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(method, Method::Post);
        assert_eq!(&path, b"/test");
        let (known_headers, _) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.transfer_encoding, Some(b"chunked".as_slice()));
        let body_encoding = parser.body_encoding(&known_headers).unwrap();
        assert!(matches!(body_encoding, BodyEncoding::Chunked));
        let body = parser
            .parse_body(&mut reader, &mut buffer, body_encoding)
            .await
            .unwrap();
        assert_eq!(body, b"chunked with trailers");
    }

    const HEAD: &[u8] = b"\
        POST /post HTTP/1.1\r\n\
        HOST: example.org\r\n\
        X-Test:  1 \r\n\
        X-Unknown: a:b\r\n\
        Content-Length: 4\r\n\
        \r\n\
    ";

    /// Parses the request line and the headers, and checks what's in the buffers.
    async fn parse_head(parser: &Parser, bytes: &[u8]) -> Result<(Method, Vec<u8>, String)> {
        fn text(known: &KnownHeaders, custom: &Option<BTreeMap<&[u8], &[u8]>>) -> String {
            format!("{:?} {:?} {custom:?}", known.host, known.content_length)
        }
        let mut reader = bytes;
        let (mut buffer1, mut buffer2) = (b"before".to_vec(), b"before".to_vec());
        let (method, path) = parser.parse_request_line(&mut reader, &mut buffer1).await?;
        let (known, custom) = parser.parse_headers(&mut reader, &mut buffer2).await?;
        let result = (method, path.to_vec(), text(&known, &custom));
        // The previous content of the buffers is cleared.
        let head = &bytes[..bytes.len() - reader.len()];
        let head = head.strip_prefix(CRLF).unwrap_or(head);
        assert_eq!([buffer1, buffer2].concat(), head);
        Ok(result)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn valid_and_invalid_heads() {
        let parser = Parser::default().with_header(b"x-test").unwrap();
        let expected = parse_head(&parser, HEAD).await.unwrap();
        assert_eq!(
            (expected.0, expected.1.as_slice()),
            (Method::Post, &b"/post"[..])
        );
        // The start of the body stays in the reader.
        let bytes = [HEAD, b"body"].concat();
        assert_eq!(parse_head(&parser, &bytes).await.as_ref(), Ok(&expected));
        // One leading empty line is allowed.
        let bytes = [b"\r\n", HEAD].concat();
        assert_eq!(parse_head(&parser, &bytes).await.as_ref(), Ok(&expected));
        let bytes = [b"\r\n\r\n", HEAD].concat();
        assert_eq!(parse_head(&parser, &bytes).await, Err(Error::BadRequest));
        assert!(parse_head(&parser, b"GET / HTTP/1.1\r\n\r\n").await.is_ok());
        for len in 0..HEAD.len() {
            assert_eq!(
                parse_head(&parser, &HEAD[..len]).await,
                Err(Error::UnexpectedEndOfFile)
            );
        }
        for headers in [
            &b"no-colon"[..],
            b"no-colon\r\nhost: a",
            b": no name",
            b"space : a",
            b"host: a\r\n folded",
            b"host: a\r\nhost: a",
            b"content-length: 1\r\ncontent-length: 1",
            b"content-length: 1\r\ntransfer-encoding: chunked",
            b"transfer-encoding: chunked\r\ncontent-length: 1",
        ] {
            let bytes = [b"GET / HTTP/1.1\r\n", headers, b"\r\n\r\n"].concat();
            assert_eq!(parse_head(&parser, &bytes).await, Err(Error::BadRequest));
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn parse_head_with_any_split() {
        let parser = Parser::default();
        for prefix in [&b""[..], b"\r\n"] {
            let bytes = [prefix, HEAD, b"body"].concat();
            for split in 0..=bytes.len() {
                let (mut client, server) = duplex(1024);
                let mut reader = BufReader::new(server);
                let (mut buffer1, mut buffer2) = (vec![], vec![]);
                let (first, second) = bytes.split_at(split);
                let send = async {
                    client.write_all(first).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    client.write_all(second).await.unwrap();
                };
                let parse = async {
                    let line = parser.parse_request_line(&mut reader, &mut buffer1).await?;
                    let headers = parser.parse_headers(&mut reader, &mut buffer2).await?;
                    Ok::<_, Error>((line, headers))
                };
                let (_, result) = tokio::join!(send, parse);
                let ((method, path), (known_headers, _)) = result.unwrap();
                assert_eq!((method, path), (Method::Post, &b"/post"[..]));
                assert_eq!(known_headers.content_length, Some(&b"4"[..]));
                let mut body = [0; 4];
                reader.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"body");
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn head_size_limits() {
        let line = memchr(LF, HEAD).unwrap() as u32 + 1;
        let headers = HEAD.len() as u32 - line;
        for (line, headers, ok) in [
            (line, headers, true),
            (line - 1, headers, false),
            (line, headers - 1, false),
            (line - 1, headers + 1, false),
            (line + 1, headers - 1, false),
        ] {
            let parser = Parser::default()
                .with_request_line_max_size(line)
                .with_headers_max_size(headers);
            let result = parse_head(&parser, HEAD).await;
            assert_eq!(result.is_ok(), ok);
            assert!(ok || result == Err(Error::RequestTooLarge));
        }
        // The default limits.
        let url = "a".repeat(16 * 1024);
        let cookie = "a".repeat(128 * 1024);
        let head = format!("GET {url} HTTP/1.1\r\nHost: a\r\nCookie: {cookie}\r\n\r\n");
        assert!(
            parse_head(&Parser::default(), head.as_bytes())
                .await
                .is_ok()
        );
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn head_timeouts() {
        async fn parse(parser: &Parser, next: bool, idle: u64, pause: u64) -> Option<Error> {
            let (mut client, server) = duplex(1024);
            let mut reader = BufReader::new(server);
            let mut buffer = vec![];
            let send = async {
                tokio::time::sleep(Duration::from_millis(idle)).await;
                client.write_all(b"GET / HT").await.unwrap();
                tokio::time::sleep(Duration::from_millis(pause)).await;
                client.write_all(b"TP/1.1\r\n\r\n").await.unwrap();
            };
            let parse = async {
                if next && let Err(err) = parser.wait_for_next_request(&mut reader).await {
                    return Some(err);
                }
                parser
                    .parse_request_line(&mut reader, &mut buffer)
                    .await
                    .err()
            };
            tokio::join!(send, parse).1
        }
        let parser = Parser::default();
        let max = 1_000;
        let timeout = Some(Error::ReadTimeout);
        // For the first request, the time spent waiting for it is included.
        assert_eq!(parse(&parser, false, 0, max - 1).await, None);
        assert_eq!(parse(&parser, false, 0, max + 1).await, timeout);
        assert_eq!(parse(&parser, false, max + 1, 0).await, timeout);
        assert_eq!(parse(&parser, false, max - 1, 2).await, timeout);
        // For the next ones, it has its own timeout.
        let short = Parser::default().with_idle_timeout(Duration::from_secs(60));
        for (parser, idle) in [(&parser, 920_000), (&short, 60_000)] {
            let (before, after) = (idle - 1, idle + 1);
            assert_eq!(parse(parser, true, before, max - 1).await, None);
            assert_eq!(parse(parser, true, before, max + 1).await, timeout);
            assert_eq!(parse(parser, true, after, 0).await, timeout);
        }
        // The headers timeout starts once the request line is complete, even if it takes
        // several reads.
        let url = "a".repeat(16 * 1024);
        for (pauses, expected) in [
            ([999, 0, 999], None),
            ([500, 499, 999], None),
            ([500, 501, 0], Some(Error::ReadTimeout)),
            ([0, 0, 1_001], Some(Error::ReadTimeout)),
        ] {
            let (mut client, server) = duplex(1024);
            let mut reader = BufReader::new(server);
            let (mut buffer1, mut buffer2) = (vec![], vec![]);
            let send = async {
                let line_end = format!("{url} HTTP/1.1\r\nHost: ");
                for (pause, part) in pauses.into_iter().zip(["GET /", &line_end, "a\r\n\r\n"]) {
                    tokio::time::sleep(Duration::from_millis(pause)).await;
                    client.write_all(part.as_bytes()).await.unwrap();
                }
            };
            let parse = async {
                parser.parse_request_line(&mut reader, &mut buffer1).await?;
                parser.parse_headers(&mut reader, &mut buffer2).await?;
                Ok(())
            };
            // The client can't send everything if the parser stops reading.
            let result = tokio::select! {
                biased;
                result = parse => result,
                _ = async { send.await; std::future::pending::<()>().await } => unreachable!(),
            };
            assert_eq!(result.err(), expected, "{pauses:?}");
        }
        // It doesn't consume anything, and fails if the connection is closed.
        let mut reader = HEAD;
        assert_eq!(parser.wait_for_next_request(&mut reader).await, Ok(()));
        assert_eq!(reader, HEAD);
        assert_eq!(
            parser.wait_for_next_request(&mut &b""[..]).await,
            Err(Error::UnexpectedEndOfFile)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn custom_headers() {
        let parser = Parser::default()
            .with_header(b"x-one")
            .unwrap()
            .with_header(b"x-two")
            .unwrap()
            .with_header(b"Host")
            .unwrap();
        let mut reader =
            &b"X-One: 1\r\nX-Other: a\r\nHost: b\r\nX-Two: 2\r\nx-one: 3\r\nx: c\r\n\r\n"[..];
        let mut buffer = vec![];
        let (known_headers, custom_headers) = parser
            .parse_headers(&mut reader, &mut buffer)
            .await
            .unwrap();
        assert_eq!(known_headers.host, Some(&b"b"[..]));
        let custom_headers: Vec<_> = custom_headers.unwrap().into_iter().collect();
        assert_eq!(
            custom_headers,
            [
                (&b"host"[..], &b"b"[..]),
                (b"x-one", b"3"),
                (b"x-two", b"2")
            ]
        );
    }

    #[test]
    fn all_known_headers() {
        macro_rules! check {
            ($($field:ident = $header:ident),* $(,)?) => {
                // There's no `..`, so this doesn't compile if a field is missing from the list.
                let check = |KnownHeaders { $($field),* }: KnownHeaders, name: &[u8]| {
                    $(assert_eq!(
                        $field.is_some(),
                        name.eq_ignore_ascii_case($header),
                        "{}",
                        $header.escape_ascii()
                    );)*
                };
                for name in [$($header),*] as [&[u8]; _] {
                    for name in [name.to_vec(), name.to_ascii_uppercase()] {
                        let mut known_headers = KnownHeaders::default();
                        set_known_header(&mut known_headers, &name, b"").unwrap();
                        check(known_headers, &name);
                        // Only some of the headers can't be repeated.
                        let mut known_headers = KnownHeaders::default();
                        set_known_header(&mut known_headers, &name, b"1").unwrap();
                        let unique = [HOST, CONTENT_LENGTH, TRANSFER_ENCODING]
                            .iter()
                            .any(|it| it.eq_ignore_ascii_case(&name));
                        assert_eq!(
                            set_known_header(&mut known_headers, &name, b"2").is_err(),
                            unique
                        );
                    }
                }
            };
        }
        #[cfg(feature = "_minimal")]
        check!(
            content_length = CONTENT_LENGTH,
            host = HOST,
            transfer_encoding = TRANSFER_ENCODING,
            if_match = IF_MATCH,
            if_none_match = IF_NONE_MATCH,
            x_hub_signature_256_hash = X_HUB_SIGNATURE_256,
        );
        #[cfg(not(feature = "_minimal"))]
        check!(
            accept = ACCEPT,
            accept_encoding = ACCEPT_ENCODING,
            accept_language = ACCEPT_LANGUAGE,
            access_control_request_headers = ACCESS_CONTROL_REQUEST_HEADERS,
            access_control_request_method = ACCESS_CONTROL_REQUEST_METHOD,
            authorization = AUTHORIZATION,
            connection = CONNECTION,
            content_encoding = CONTENT_ENCODING,
            content_length = CONTENT_LENGTH,
            content_type = CONTENT_TYPE,
            cookie = COOKIE,
            expect = EXPECT,
            host = HOST,
            if_match = IF_MATCH,
            if_modified_since = IF_MODIFIED_SINCE,
            if_none_match = IF_NONE_MATCH,
            if_range = IF_RANGE,
            if_unmodified_since = IF_UNMODIFIED_SINCE,
            origin = ORIGIN,
            range = RANGE,
            referer = REFERER,
            sec_ch_ua = SEC_CH_UA,
            sec_ch_ua_mobile = SEC_CH_UA_MOBILE,
            sec_ch_ua_platform = SEC_CH_UA_PLATFORM,
            sec_fetch_dest = SEC_FETCH_DEST,
            sec_fetch_mode = SEC_FETCH_MODE,
            sec_fetch_site = SEC_FETCH_SITE,
            sec_fetch_user = SEC_FETCH_USER,
            transfer_encoding = TRANSFER_ENCODING,
            user_agent = USER_AGENT,
            x_csrf_token = X_CSRF_TOKEN,
            x_forwarded_for = X_FORWARDED_FOR,
            x_forwarded_host = X_FORWARDED_HOST,
            x_forwarded_proto = X_FORWARDED_PROTO,
            x_real_ip = X_REAL_IP,
            x_hub_signature_256_hash = X_HUB_SIGNATURE_256,
        );
    }
}
