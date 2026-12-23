## min_http11_parser &nbsp;[![LICENSE](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![crates.io Version](https://img.shields.io/crates/v/min_http11_parser.svg)](https://crates.io/crates/min_http11_parser) [![Documentation](https://docs.rs/min_http11_parser/badge.svg)](https://docs.rs/min_http11_parser)

```rust
let parser = Parser::default();
let mut reader = BufReader::new(reader);
let mut buffer1 = vec![];
let mut buffer2 = vec![];
let (method, path) = parser.parse_request_line(&mut reader, &mut buffer1).await?;
let (known_headers, _other_headers) = parser.parse_headers(&mut reader, &mut buffer2).await?;
```

The request line is parsed separately, so that you have the option to abort early based on just the request line.

The `parse_*` methods clear the buffer they are given, so the buffers can be reused for the next requests.

### Keep-alive

```rust
loop {
    match async {
        let (method, path) = parser.parse_request_line(&mut reader, &mut buffer1).await?;
        let (known_headers, _other_headers) = parser.parse_headers(&mut reader, &mut buffer2).await?;
        // Read the body if there's one, send the response and flush it.
        parser.wait_for_next_request(&mut reader).await
    }
    .await
    {
        Ok(_) => {}
        // The client closed the connection, or it was idle for too long.
        Err(Error::UnexpectedEndOfFile | Error::ReadTimeout) => break,
        Err(err) => {
            eprintln!("{err}");
            break;
        }
    }
}
// Close the connection.
```

`wait_for_next_request` waits for the next request for up to the idle timeout.

A client closing the connection, even abruptly, is always an `UnexpectedEndOfFile`.

After any other error, the connection can't be reused, but you can still send an error response before closing it.

Don't forget to read the headers and the body of a request before parsing the next one, even if you don't need them.

### Options

```rust
let parser = Parser::default()
    .with_header(b"x-request-id")?               // returned in _other_headers
    .with_idle_timeout(Duration::from_secs(920)) // only used by wait_for_next_request
    .with_request_line_read_timeout(Duration::from_secs(1))
    .with_headers_read_timeout(Duration::from_secs(1))
    .with_body_read_timeout(Duration::from_secs(10))
    .with_request_line_max_size(16_640)
    .with_headers_max_size(135_168)
    .with_body_max_size(65_536);
```

These are the default values, except for the custom header.

Behind a proxy, the idle timeout should be longer than the one of the proxy, so that the proxy is the one closing idle
connections.

### Request body

Read the whole body into the buffer:

```rust
let encoding = parser.body_encoding(&known_headers)?;
let body = parser.parse_body(&mut reader, &mut buffer, encoding).await?;
```

Or read it in steps, and decide whether to continue after each one:

```rust
let max_bytes = NonZeroUsize::new(1024).unwrap();
let mut decoder = parser.body_decoder(encoding)?;
// Appends what is available, at most 1024 bytes. Returns 0 at the end of the body.
while decoder.read_part(&mut reader, &mut buffer, max_bytes).await? > 0 {
    if found_what_i_need(&buffer) {
        break;
    }
}
// Required before parsing the next request of a keep-alive connection.
// Use `read_rest` instead to get the rest of the body.
decoder.skip_rest(&mut reader).await?;
```

`read_part` and `read_rest` append to the buffer without clearing it, and the body read timeout doesn't apply to them.

The maximum can't be 0, because reading 0 bytes would look like the end of the body. When it's computed, this ends the
loop once there's nothing left to ask for:

```rust
while let Some(max_bytes) = NonZeroUsize::new(limit - buffer.len()) {
    if decoder.read_part(&mut reader, &mut buffer, max_bytes).await? == 0 {
        break;
    }
}
```

`read_part_with` gives access to the data without copying it to a buffer.

Or decode bytes that are already in memory. The data is borrowed from the input:

```rust
let mut decoder = BodyDecoder::new(encoding)?;
let mut input: &[u8] = bytes;
loop {
    match decoder.decode(&mut input, max_bytes)? {
        BodyPart::Data(data) => consume(data),
        BodyPart::NeedMore => break, // call again with the next bytes
        BodyPart::End => break,      // input is now at the start of the next request
    }
}
```

The maximum body size of the parser counts either the bytes on the wire (the default), or the decoded bytes:

```rust
Parser::default().with_body_max_size(65_536); // same as BodySizeLimit::WireBytes(65_536)
Parser::default().with_body_max_size(BodySizeLimit::BodyBytes(65_536));
```
