use core::fmt::Display;
use cosmian_crypto_base::Error as CryptoBaseError;
use libcrux_traits::digest::UpdateError;

#[derive(Debug)]
pub enum Error {
    Base(CryptoBaseError),
    Deserialization(String),
    Sha3(UpdateError),
    Other(String),
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Base(e) => write!(f, "{e}"),
            Self::Deserialization(s) => write!(f, "deserialization error: {s}"),
            Self::Sha3(e) => write!(f, "SHA3 error: {e}"),
            Self::Other(s) => write!(f, "other error: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<UpdateError> for Error {
    fn from(e: UpdateError) -> Self {
        Self::Sha3(e)
    }
}

impl From<CryptoBaseError> for Error {
    fn from(e: CryptoBaseError) -> Self {
        Self::Base(e)
    }
}
