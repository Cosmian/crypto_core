use core::fmt::Display;

/// Error type for this crate.
#[derive(Debug)]
pub enum CryptoCoreError {
    Base(cosmian_crypto_base::Error),
    CiphertextTooSmallError {
        ciphertext_len: usize,
        min: u64,
    },
    CiphertextTooBigError {
        ciphertext_len: usize,
        max: u64,
    },
    ConversionError(String),
    DecryptionError(String),
    DeserializationEmptyError,
    DeserializationIoError {
        bytes_len: usize,
        error: String,
    },
    DeserializationSizeError {
        given: usize,
        expected: usize,
    },
    EllipticCurveError(String),
    EncryptionError(String),
    GenericDeserializationError(String),
    GenericSerializationError(String),
    InvalidBytesLength {
        msg: String,
        given: usize,
        expected: Option<usize>,
    },
    PlaintextTooBigError {
        plaintext_len: usize,
        max: u64,
    },
    SerializationIoError {
        bytes_len: usize,
        error: std::io::Error,
    },
    SignatureError(String),
    StreamCipherError(String),
    TryFromSliceError {
        expected: usize,
        given: usize,
    },
    WriteLeb128Error {
        value: u64,
        error: std::io::Error,
    },
    Shamir(String),
}

impl Display for CryptoCoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Base(e) => write!(f, "crypto base error: {e}"),
            Self::CiphertextTooSmallError {
                ciphertext_len,
                min,
            } => write!(
                f,
                "when decrypting, ciphertext of {ciphertext_len} bytes is too small, min is {min} \
                 bytes"
            ),
            Self::CiphertextTooBigError {
                ciphertext_len,
                max,
            } => write!(
                f,
                "when decrypting, ciphertext of {ciphertext_len} bytes is too big, max is {max} \
                 bytes"
            ),
            Self::ConversionError(err) => write!(f, "failed to convert: {err}"),
            Self::DecryptionError(e) => write!(f, "decryption error: {e}"),
            Self::DeserializationEmptyError => {
                write!(f, "empty input when parsing bytes")
            }
            Self::DeserializationSizeError { given, expected } => write!(
                f,
                "wrong size when parsing bytes: {given} given should be {expected}"
            ),
            Self::EllipticCurveError(e) => write!(f, "NIST elliptic curve error: {e}"),
            Self::EncryptionError(e) => write!(f, "encryption error: {e}"),
            Self::GenericDeserializationError(err) => {
                write!(f, "deserialization error: {err}")
            }
            Self::GenericSerializationError(err) => {
                write!(f, "serialization error: {err}")
            }
            Self::InvalidBytesLength {
                msg,
                given,
                expected,
            } => match expected {
                Some(expected_length) => write!(
                    f,
                    "{msg}: invalid key length: got {given}, expected: {expected_length}",
                ),
                None => {
                    write!(f, "{msg}: invalid key length: got {given}")
                }
            },
            Self::PlaintextTooBigError { plaintext_len, max } => write!(
                f,
                "when encrypting, plaintext of {plaintext_len} bytes is too big, max is {max} \
                 bytes"
            ),
            Self::DeserializationIoError { bytes_len, error } => {
                write!(f, "when reading {bytes_len} bytes, {error}")
            }
            Self::SerializationIoError { bytes_len, error } => {
                write!(f, "when writing {bytes_len} bytes, {error}")
            }
            Self::SignatureError(e) => write!(f, "error during signature: {e}"),
            Self::StreamCipherError(e) => write!(f, "stream cipher error: {e}"),
            Self::TryFromSliceError { expected, given } => {
                write!(
                    f,
                    "try from slice error: {given} was given when {expected} was expected"
                )
            }
            Self::WriteLeb128Error { value, error } => {
                write!(f, "when writing {value} as LEB128 size, IO error {error}")
            }
            Self::Shamir(str) => write!(f, "Shamir secret sharing error: {str}"),
        }
    }
}

impl std::error::Error for CryptoCoreError {}

impl From<cosmian_crypto_base::Error> for CryptoCoreError {
    fn from(e: cosmian_crypto_base::Error) -> Self {
        Self::Base(e)
    }
}
