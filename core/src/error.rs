use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Error, Debug, PartialEq)]
pub enum Error {
    #[error("Unknown method {:?}", .0)]
    UnknownMethod(String),
    #[error("Unsupported version {:?}", .0)]
    UnsupportedVersion(String),
    #[error("Unknown header name {:?}", .0)]
    UnknownHeaderName(String),
    #[error("Custom header name is not lowercase {:?}", .0)]
    CustomHeaderNameNotLowercase(String),
    #[error("Invalid header name {:?}", .0)]
    InvalidHeaderName(String),
    #[error("Bad request")]
    BadRequest,
    #[error(transparent)]
    ReadError(#[from] IoError),
    /// The connection was closed, either cleanly or abruptly.
    #[error("Unexpected eof")]
    UnexpectedEndOfFile,
    #[error("Request too large")]
    RequestTooLarge,
    #[error("Read timeout")]
    ReadTimeout,
    #[error("Unsupported transfer-encoding")]
    UnsupportedTransferEncoding,
}

#[derive(Error, Debug)]
#[error(transparent)]
pub struct IoError(#[from] io::Error);

impl PartialEq for IoError {
    fn eq(&self, other: &Self) -> bool {
        self.0.kind() == other.0.kind()
    }
}

impl From<io::Error> for Error {
    /// The errors caused by the other side closing the connection are converted to
    /// [`Error::UnexpectedEndOfFile`], and the other ones to [`Error::ReadError`].
    fn from(value: io::Error) -> Self {
        match value.kind() {
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => Self::UnexpectedEndOfFile,
            _ => Self::ReadError(IoError(value)),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn closed_connection() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert_eq!(
                Error::from(io::Error::from(kind)),
                Error::UnexpectedEndOfFile
            );
        }
    }

    #[test]
    fn other_io_errors() {
        let err = Error::from(io::Error::other("the cause"));
        assert!(matches!(err, Error::ReadError(_)));
        assert_eq!(err.to_string(), "the cause");
    }
}
