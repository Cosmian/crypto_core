use core::fmt::Display;

/// Error type for this crate.
#[derive(Debug)]
pub enum CryptoCoreError {
    Base(cosmian_crypto_base::Error),
    DecryptionError(String),
    EncryptionError(String),
    GenericDeserializationError(String),
    GenericSerializationError(String),
    InvalidBytesLength {
        msg: String,
        given: usize,
        expected: Option<usize>,
    },
    Shamir(String),
}

impl Display for CryptoCoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Base(e) => write!(f, "crypto base error: {e}"),
            Self::DecryptionError(e) => write!(f, "decryption error: {e}"),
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
